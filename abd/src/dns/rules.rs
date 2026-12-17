// Copyright (C) 2026 Mercury Li
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 3 as
// published by the Free Software Foundation.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

//! The rules that bring the filtered apps' lookups here.
//!
//! netd sends an app's lookups from sockets it gives to the app: the
//! packet filter sees them as root's, but policy routing sees the app. So
//! a policy rule for each range of active UIDs, protocol and family sends
//! port 53 to our table, whose local route delivers to the loopback
//! interface; a TPROXY rule there hands what came by that route to the
//! listener.
//!
//! The policy rules go in last and come out first: TPROXY without them
//! does nothing, but they without TPROXY would leave the apps' lookups
//! with nobody to answer them. They need no packet filter lock.

use std::collections::BTreeSet;
use std::io;

use anyhow::{Context as _, ensure};

use super::netlink::{self, Netlink, Rule, Source};
use super::serve::{RouteMode, SharedRouteMode};
use super::{CHAIN, OUT_CHAIN, SOURCE_V4, SOURCE_V6};
use crate::capture::{MARK_BYPASS, MARK_DNS};
use crate::rules::{
    Families, Family, Jump, Tools, install_chains, is_bpf_rejected, remove_chains, uid_ranges,
};
use crate::xtbpf::{self, XtBpf};

/// The most rules of a family: one for each protocol and source of each
/// of the most UID ranges capture takes, and room for what a run before
/// left.
const MAX_RULES: usize = 4 * 4096 + 64;
const SOURCES: [Source; 2] = [Source::Unset, Source::Anchor];
const PROTOCOLS: [u8; 2] = [libc::IPPROTO_UDP as u8, libc::IPPROTO_TCP as u8];
const JUMPS: [Jump; 2] = [
    Jump {
        table: "mangle",
        from: "PREROUTING",
        packets: &["-i", "lo", "-p", "udp", "--dport", "53"],
        chain: CHAIN,
    },
    Jump {
        table: "mangle",
        from: "PREROUTING",
        packets: &["-i", "lo", "-p", "tcp", "--dport", "53"],
        chain: CHAIN,
    },
];
const BPF_JUMPS: [Jump; 4] = [
    Jump {
        table: "mangle",
        from: "PREROUTING",
        packets: &["-i", "lo", "-p", "udp", "--dport", "53"],
        chain: CHAIN,
    },
    Jump {
        table: "mangle",
        from: "PREROUTING",
        packets: &["-i", "lo", "-p", "tcp", "--dport", "53"],
        chain: CHAIN,
    },
    Jump {
        table: "mangle",
        from: "OUTPUT",
        packets: &["!", "-o", "lo", "-p", "udp", "--dport", "53"],
        chain: OUT_CHAIN,
    },
    Jump {
        table: "mangle",
        from: "OUTPUT",
        packets: &["!", "-o", "lo", "-p", "tcp", "--dport", "53"],
        chain: OUT_CHAIN,
    },
];
const ALL_CHAINS: [(&str, &str); 2] = [("mangle", OUT_CHAIN), ("mangle", CHAIN)];

/// What changes the kernel's rules.
pub(super) trait Kernel {
    fn tools(&mut self) -> &mut dyn Tools;
    /// Adds a rule, or deletes it; one already as asked is no failure.
    fn rule(&mut self, add: bool, rule: &Rule) -> io::Result<()>;
    /// Adds or deletes the single fixed fwmark rule for `xt_bpf` DNS capture.
    fn fwmark_rule(&mut self, add: bool, v6: bool) -> io::Result<()>;
    /// Deletes a rule of ours of the family, whichever; false if none is left.
    fn any_rule(&mut self, v6: bool) -> io::Result<bool>;
}

pub(super) struct System {
    tools: crate::rules::System,
    netlink: Netlink,
}

impl System {
    pub(super) fn open() -> io::Result<Self> {
        Ok(Self {
            tools: crate::rules::System,
            netlink: Netlink::open()?,
        })
    }
}

impl Kernel for System {
    fn tools(&mut self) -> &mut dyn Tools {
        &mut self.tools
    }

    fn rule(&mut self, add: bool, rule: &Rule) -> io::Result<()> {
        let already = if add { libc::EEXIST } else { libc::ENOENT };
        match self.netlink.change(netlink::rule(add, rule)) {
            Err(error) if error.raw_os_error() == Some(already) => Ok(()),
            done => done,
        }
    }

    fn fwmark_rule(&mut self, add: bool, v6: bool) -> io::Result<()> {
        let already = if add { libc::EEXIST } else { libc::ENOENT };
        match self.netlink.change(netlink::fwmark_rule(add, v6)) {
            Err(error) if error.raw_os_error() == Some(already) => Ok(()),
            done => done,
        }
    }

    fn any_rule(&mut self, v6: bool) -> io::Result<bool> {
        match self.netlink.change(netlink::any_rule(v6)) {
            Ok(()) => Ok(true),
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Chain {
    Unknown,
    Absent,
    Linked,
}

/// The rules in the kernel, as far as they are known.
pub(super) struct Rules {
    kernel: Box<dyn Kernel>,
    bpf: Option<XtBpf>,
    bpf_rejected: bool,
    bpf_cleanup_pending: bool,
    mode: SharedRouteMode,
    legacy_supported: bool,
    /// Where TPROXY delivers.
    port: u16,
    /// Whether IPv6 lookups have a route to be brought by.
    v6: bool,
    /// None when what is there is not known: all of ours go first.
    installed: Option<BTreeSet<Rule>>,
    /// Per-family fwmark rule state in `xt_bpf` mode.
    fwmark_armed: Option<[bool; 2]>,
    chains: [Chain; 2],
}

impl Rules {
    pub(super) fn new(kernel: Box<dyn Kernel>, port: u16, v6: bool, bpf: Option<XtBpf>) -> Self {
        let mode = SharedRouteMode::new(if bpf.is_some() {
            RouteMode::Marked
        } else {
            RouteMode::AnchorSource
        });
        Self {
            kernel,
            bpf,
            bpf_rejected: false,
            bpf_cleanup_pending: false,
            mode,
            legacy_supported: true,
            port,
            v6,
            installed: None,
            fwmark_armed: None,
            chains: [Chain::Unknown; 2],
        }
    }

    pub(super) fn route_mode(&self) -> SharedRouteMode {
        self.mode.clone()
    }

    pub(super) fn set_legacy_supported(&mut self, supported: bool) {
        self.legacy_supported = supported;
    }

    pub(super) fn legacy_supported(&self) -> bool {
        self.legacy_supported
    }

    pub(super) fn using_bpf(&self) -> bool {
        self.bpf.is_some()
    }

    pub(super) fn bpf_rejected(&self) -> bool {
        self.bpf_rejected
    }

    pub(super) fn bpf_chains_clean(&self) -> bool {
        !self.bpf_cleanup_pending
    }

    /// Cleans up any `xt_bpf` DNS rules and switches permanently to legacy
    /// anchor-source policy routing.
    pub(super) fn disable_bpf(&mut self) -> anyhow::Result<()> {
        if self.bpf.is_none() && !self.bpf_cleanup_pending {
            return Ok(());
        }
        let cleaned = self.remove();
        self.bpf = None;
        self.mode.set(RouteMode::AnchorSource);
        self.bpf_cleanup_pending = cleaned.is_err();
        cleaned
    }

    /// Where TPROXY is to deliver, and whether IPv6 lookups have a route.
    pub(super) fn serve(&mut self, port: u16, v6: bool) {
        self.port = port;
        self.v6 = v6;
    }

    pub(super) fn has_v6(&self) -> bool {
        self.v6
    }

    fn wanted(&self, uids: &BTreeSet<u32>, families: Families) -> BTreeSet<Rule> {
        let v6 = self.v6 && families == Families::DualStack;
        let ranges = uid_ranges(uids);
        [false, true]
            .into_iter()
            .filter(|&family| !family || v6)
            .flat_map(|family| {
                ranges.iter().flat_map(move |&uids| {
                    PROTOCOLS.into_iter().flat_map(move |proto| {
                        SOURCES.map(|source| Rule {
                            v6: family,
                            uids,
                            proto,
                            source,
                        })
                    })
                })
            })
            .collect()
    }

    /// Brings the lookups of `uids` here, and only theirs. A failure
    /// leaves none brought.
    pub(super) fn set(&mut self, uids: &BTreeSet<u32>, families: Families) -> anyhow::Result<()> {
        if self.bpf.is_some() {
            return self.set_bpf(uids, families);
        }
        self.set_legacy(uids, families)
    }

    fn set_legacy(&mut self, uids: &BTreeSet<u32>, families: Families) -> anyhow::Result<()> {
        if self.bpf_cleanup_pending {
            self.disable_bpf()?;
        }
        let wanted = self.wanted(uids, families);
        let settled = Family::BOTH.iter().all(|&family| {
            let chain = self.chains[family as usize];
            chain
                == if has(&wanted, family) {
                    Chain::Linked
                } else {
                    Chain::Absent
                }
        });
        if settled && self.installed.as_ref() == Some(&wanted) {
            return Ok(());
        }
        let applied = self.apply(&wanted);
        if applied.is_err()
            && let Err(error) = self.withdraw()
        {
            return applied.context(format!("also failed to withdraw: {error:#}"));
        }
        applied
    }

    fn apply(&mut self, wanted: &BTreeSet<Rule>) -> anyhow::Result<()> {
        ensure!(
            wanted.len() <= 2 * MAX_RULES,
            "too many UID ranges for lookup rules"
        );
        for family in Family::BOTH {
            if has(wanted, family) {
                let linked = self.chains[family as usize] == Chain::Linked;
                self.chains[family as usize] = Chain::Unknown;
                install_chain(self.kernel.tools(), family, self.port, linked)?;
                self.chains[family as usize] = Chain::Linked;
            }
        }
        let current = match self.installed.take() {
            Some(current) => current,
            None => {
                self.withdraw()?;
                self.installed.take().unwrap_or_default()
            }
        };
        for rule in wanted.difference(&current) {
            self.kernel
                .rule(true, rule)
                .context("adding a lookup rule")?;
        }
        for rule in current.difference(wanted) {
            self.kernel
                .rule(false, rule)
                .context("removing a lookup rule")?;
        }
        self.installed = Some(wanted.clone());
        for family in Family::BOTH {
            if !has(wanted, family) && self.chains[family as usize] != Chain::Absent {
                self.chains[family as usize] = Chain::Unknown;
                remove_chain(self.kernel.tools(), family)?;
                self.chains[family as usize] = Chain::Absent;
            }
        }
        Ok(())
    }

    fn set_bpf(&mut self, uids: &BTreeSet<u32>, families: Families) -> anyhow::Result<()> {
        let want = [
            !uids.is_empty(),
            !uids.is_empty() && self.v6 && families == Families::DualStack,
        ];
        let settled = Family::BOTH.iter().all(|&family| {
            let idx = family as usize;
            let expected = if want[idx] {
                Chain::Linked
            } else {
                Chain::Absent
            };
            self.chains[idx] == expected
        });
        if settled && self.fwmark_armed == Some(want) {
            return Ok(());
        }
        let applied = self.apply_bpf(want);
        if let Err(error) = applied {
            if is_bpf_rejected(&error) {
                self.bpf_rejected = true;
                eprintln!("dns: {error:#}; falling back to xt_owner");
                if let Err(cleanup) = self.disable_bpf() {
                    return Err(
                        error.context(format!("also failed to clean up xt_bpf rules: {cleanup:#}"))
                    );
                }
                ensure!(
                    self.legacy_supported,
                    "kernel cannot fall back to legacy lookup rules"
                );
                return self.set_legacy(uids, families);
            }
            if let Err(withdraw_err) = self.withdraw() {
                return Err(error.context(format!("also failed to withdraw: {withdraw_err:#}")));
            }
            return Err(error);
        }
        Ok(())
    }

    fn apply_bpf(&mut self, want: [bool; 2]) -> anyhow::Result<()> {
        let bpf = self.bpf.clone().expect("xt_bpf handle");
        let current = match self.fwmark_armed.take() {
            Some(current) => current,
            None => {
                self.withdraw()?;
                self.fwmark_armed.take().unwrap_or([false, false])
            }
        };
        for family in Family::BOTH {
            let idx = family as usize;
            if want[idx] && self.chains[idx] != Chain::Linked {
                let linked = self.chains[idx] == Chain::Linked;
                self.chains[idx] = Chain::Unknown;
                install_bpf_chains(self.kernel.tools(), family, self.port, linked)?;
                self.chains[idx] = Chain::Linked;
            }
        }
        for family in Family::BOTH {
            let idx = family as usize;
            let v6 = family == Family::V6;
            if want[idx] && !current[idx] {
                self.kernel
                    .fwmark_rule(true, v6)
                    .context("adding DNS fwmark rule")?;
            } else if !want[idx] && current[idx] {
                bpf.set_config(dns_cfg_slot(family), false)?;
                self.kernel
                    .fwmark_rule(false, v6)
                    .context("removing DNS fwmark rule")?;
            }
        }
        for family in Family::BOTH {
            bpf.set_config(dns_cfg_slot(family), want[family as usize])?;
        }
        self.fwmark_armed = Some(want);
        for family in Family::BOTH {
            let idx = family as usize;
            if !want[idx] && self.chains[idx] != Chain::Absent {
                self.chains[idx] = Chain::Unknown;
                remove_chain(self.kernel.tools(), family)?;
                self.chains[idx] = Chain::Absent;
            }
        }
        Ok(())
    }

    /// Takes every rule of ours away, whatever is known of them: the
    /// lookups are the system's again.
    pub(super) fn withdraw(&mut self) -> anyhow::Result<()> {
        if let Some(bpf) = &self.bpf {
            let _ = bpf.set_config(xtbpf::CFG_DNS_V4, false);
            let _ = bpf.set_config(xtbpf::CFG_DNS_V6, false);
        }
        self.installed = None;
        self.fwmark_armed = None;
        for v6 in [false, true] {
            let mut left = true;
            for _ in 0..MAX_RULES {
                left = self
                    .kernel
                    .any_rule(v6)
                    .context("withdrawing lookup rules")?;
                if !left {
                    break;
                }
            }
            ensure!(!left, "lookup rules are still there");
        }
        self.installed = Some(BTreeSet::new());
        self.fwmark_armed = Some([false, false]);
        Ok(())
    }

    /// Withdraws the rules, then takes the TPROXY rules away. Both
    /// families are tried whatever happens to either.
    pub(super) fn remove(&mut self) -> anyhow::Result<()> {
        let withdrawn = self.withdraw();
        self.chains = [Chain::Unknown; 2];
        let removed = remove_tproxy(self.kernel.tools());
        for (chain, removed) in self.chains.iter_mut().zip(&removed) {
            if removed.is_ok() {
                *chain = Chain::Absent;
            }
        }
        let [v4, v6] = removed;
        let result = crate::cleanup::finish([withdrawn, v4, v6]);
        if result.is_ok() {
            self.bpf_cleanup_pending = false;
        }
        result
    }
}

/// Takes the TPROXY rules of each family away, whatever happens to the
/// other. They need only the packet filter's tools.
pub(super) fn remove_tproxy(tools: &mut dyn Tools) -> [anyhow::Result<()>; 2] {
    Family::BOTH.map(|family| remove_chain(tools, family))
}

fn has(rules: &BTreeSet<Rule>, family: Family) -> bool {
    rules.iter().any(|rule| rule.v6 == (family == Family::V6))
}

/// What came by our route, from the source it gives, to anywhere but
/// this device: to the listener at `port`.
fn chain(family: Family, port: u16) -> String {
    let (source, not_to, on) = match family {
        Family::V4 => (
            format!("{SOURCE_V4}/32"),
            "127.0.0.0/8".to_owned(),
            "127.0.0.1",
        ),
        Family::V6 => (
            format!("{SOURCE_V6}/128"),
            format!("{SOURCE_V6}/128"),
            "::1",
        ),
    };
    let mut text = format!("*mangle\n:{CHAIN} - [0:0]\n");
    for proto in ["udp", "tcp"] {
        text.push_str(&format!(
            "-A {CHAIN} -s {source} ! -d {not_to} -p {proto} -j TPROXY --on-ip {on} --on-port {port}\n"
        ));
    }
    text.push_str("COMMIT\n");
    text
}

fn dns_cfg_slot(family: Family) -> u32 {
    match family {
        Family::V4 => xtbpf::CFG_DNS_V4,
        Family::V6 => xtbpf::CFG_DNS_V6,
    }
}

fn dns_pin(family: Family) -> &'static str {
    match family {
        Family::V4 => xtbpf::PIN_DNS_V4,
        Family::V6 => xtbpf::PIN_DNS_V6,
    }
}

/// Static mangle OUTPUT (xt_bpf marking) and PREROUTING (TPROXY) chains for
/// `xt_bpf` DNS capture. Only loopback destinations are skipped so LAN
/// resolvers remain filterable.
fn bpf_chains(family: Family, port: u16) -> String {
    let (not_to, on) = match family {
        Family::V4 => ("127.0.0.0/8".to_owned(), "127.0.0.1"),
        Family::V6 => (format!("{SOURCE_V6}/128"), "::1"),
    };
    let bypass = format!("{MARK_BYPASS:#x}/{MARK_BYPASS:#x}");
    let dns = format!("{MARK_DNS:#x}/{MARK_DNS:#x}");
    let ours = format!("{MARK_DNS:#x}/{:#x}", MARK_DNS | MARK_BYPASS);
    let mut text = format!(
        "*mangle\n:{OUT_CHAIN} - [0:0]\n:{CHAIN} - [0:0]\n\
         -A {OUT_CHAIN} -m mark --mark {bypass} -j RETURN\n\
         -A {OUT_CHAIN} -d {not_to} -j RETURN\n"
    );
    if family == Family::V6 {
        text.push_str(&format!("-A {OUT_CHAIN} -d ::1/128 -j RETURN\n"));
    }
    text.push_str(&format!(
        "-A {OUT_CHAIN} -m bpf --object-pinned {} -j MARK --set-xmark {dns}\n",
        dns_pin(family)
    ));
    for proto in ["udp", "tcp"] {
        text.push_str(&format!(
            "-A {CHAIN} ! -d {not_to} -p {proto} -m mark --mark {ours} \
             -j TPROXY --on-ip {on} --on-port {port} --tproxy-mark {dns}\n"
        ));
    }
    text.push_str("COMMIT\n");
    text
}

fn install_bpf_chains(
    tools: &mut dyn Tools,
    family: Family,
    port: u16,
    linked: bool,
) -> anyhow::Result<()> {
    install_chains(tools, family, &bpf_chains(family, port), &BPF_JUMPS, linked)
}

fn install_chain(
    tools: &mut dyn Tools,
    family: Family,
    port: u16,
    linked: bool,
) -> anyhow::Result<()> {
    install_chains(tools, family, &chain(family, port), &JUMPS, linked)
}

fn remove_chain(tools: &mut dyn Tools, family: Family) -> anyhow::Result<()> {
    remove_chains(tools, family, &ALL_CHAINS, BPF_JUMPS.iter().rev())
}

#[cfg(test)]
mod tests;
