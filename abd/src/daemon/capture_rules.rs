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

use std::collections::BTreeSet;

use anyhow::Result;

use crate::{dns, rules};

pub(super) trait TcpCapture {
    fn set_block_dot_853(&mut self, families: Option<rules::Families>);
    fn using_bpf(&self) -> bool;
    fn bpf_chains_clean(&self) -> bool;
    fn disable_bpf(&mut self) -> Result<()>;
    fn set(
        &mut self,
        uids: &BTreeSet<u32>,
        families: rules::Families,
        owners: rules::Owners,
    ) -> Result<()>;
    fn remove(&mut self) -> Result<()>;
}

impl TcpCapture for rules::Rules {
    fn set_block_dot_853(&mut self, families: Option<rules::Families>) {
        Self::set_block_dot_853(self, families);
    }

    fn using_bpf(&self) -> bool {
        Self::using_bpf(self)
    }

    fn bpf_chains_clean(&self) -> bool {
        Self::bpf_chains_clean(self)
    }

    fn disable_bpf(&mut self) -> Result<()> {
        Self::disable_bpf(self)
    }

    fn set(
        &mut self,
        uids: &BTreeSet<u32>,
        families: rules::Families,
        owners: rules::Owners,
    ) -> Result<()> {
        Self::set(self, uids, families, owners)
    }

    fn remove(&mut self) -> Result<()> {
        Self::remove(self)
    }
}

pub(super) trait DnsCapture {
    fn active_families(&self, requested: rules::Families) -> Option<rules::Families>;
    fn using_bpf(&self) -> bool;
    fn bpf_rejected(&self) -> bool;
    fn bpf_chains_clean(&self) -> bool;
    fn disable_bpf(&mut self) -> Result<()>;
    fn set(&mut self, uids: &BTreeSet<u32>, families: rules::Families) -> bool;
    fn withdraw(&mut self) -> Result<()>;
    fn remove(&mut self) -> Result<()>;
}

impl DnsCapture for dns::Dns {
    fn active_families(&self, requested: rules::Families) -> Option<rules::Families> {
        Self::active_families(self, requested)
    }

    fn using_bpf(&self) -> bool {
        Self::using_bpf(self)
    }

    fn bpf_rejected(&self) -> bool {
        Self::bpf_rejected(self)
    }

    fn bpf_chains_clean(&self) -> bool {
        Self::bpf_chains_clean(self)
    }

    fn disable_bpf(&mut self) -> Result<()> {
        Self::disable_bpf(self)
    }

    fn set(&mut self, uids: &BTreeSet<u32>, families: rules::Families) -> bool {
        Self::set(self, uids, families)
    }

    fn withdraw(&mut self) -> Result<()> {
        Self::withdraw(self)
    }

    fn remove(&mut self) -> Result<()> {
        Self::remove(self)
    }
}

/// The rules that bring the active apps' connections and lookups here,
/// changed together for the same apps.
pub(super) struct CaptureRules<T = rules::Rules, D = dns::Dns> {
    tcp: T,
    dns: D,
    want_block_dot_853: bool,
    pins_pending_removal: bool,
    dns_uids: BTreeSet<u32>,
    dns_families: Option<rules::Families>,
}

impl CaptureRules<rules::Rules, dns::Dns> {
    /// Resolves once the DNS serving task stops so TCP 853 rejection can be
    /// withdrawn immediately.
    pub(super) async fn dns_stopped(&mut self) {
        self.dns.stopped().await;
    }
}

impl<T: TcpCapture, D: DnsCapture> CaptureRules<T, D> {
    pub(super) fn new(tcp: T, dns: D) -> Self {
        Self {
            tcp,
            dns,
            want_block_dot_853: false,
            pins_pending_removal: false,
            dns_uids: BTreeSet::new(),
            dns_families: None,
        }
    }

    fn retry_bpf_cleanup(&mut self) {
        if !self.pins_pending_removal {
            return;
        }
        if !self.tcp.bpf_chains_clean()
            && let Err(error) = self.tcp.disable_bpf()
        {
            eprintln!("rules: {error:#}");
        }
        if !self.dns.bpf_chains_clean()
            && let Err(error) = self.dns.disable_bpf()
        {
            eprintln!("dns: {error:#}");
        }
        self.try_remove_pins();
    }

    fn try_remove_pins(&mut self) {
        if self.pins_pending_removal
            && !self.tcp.using_bpf()
            && !self.dns.using_bpf()
            && self.tcp.bpf_chains_clean()
            && self.dns.bpf_chains_clean()
        {
            crate::xtbpf::remove_pins();
            self.pins_pending_removal = false;
        }
    }

    /// Only refuse TCP 853 when port-53 DNS capture is live and installed for
    /// the same UIDs and address families so apps always keep a working DNS path.
    pub(super) fn set_block_dot_853(&mut self, enabled: bool) {
        self.want_block_dot_853 = enabled;
    }

    /// Captures the apps of `uids`. Lookups follow what connections do:
    /// none are brought for apps whose connections are not. A failure of
    /// lookup capture is its own, and leaves connections filtered.
    pub(super) fn set(
        &mut self,
        uids: &BTreeSet<u32>,
        families: rules::Families,
        owners: rules::Owners,
    ) -> Result<()> {
        self.retry_bpf_cleanup();
        let dot_families = self
            .want_block_dot_853
            .then(|| self.dns.active_families(families))
            .flatten();
        // Only keep TCP 853 rejection in the initial restore when port-53
        // capture is already confirmed for every requested UID and family.
        let dns_ready = owners == rules::Owners::Confirmed
            && !uids.is_empty()
            && self.dns_families == Some(families)
            && uids.is_subset(&self.dns_uids);
        let initial_dot = if dns_ready { dot_families } else { None };
        let tcp_was_bpf = self.tcp.using_bpf();
        self.tcp.set_block_dot_853(initial_dot);
        let tcp = self.tcp.set(uids, families, owners);
        if tcp_was_bpf && !self.tcp.using_bpf() {
            self.pins_pending_removal = true;
            if let Err(error) = self.dns.disable_bpf() {
                eprintln!("dns: {error:#}");
            }
            self.try_remove_pins();
        }
        let lookups = if tcp.is_ok() { uids } else { &BTreeSet::new() };
        let dns_installed = self.dns.set(lookups, families);
        if dns_installed && !lookups.is_empty() {
            self.dns_uids = lookups.clone();
            self.dns_families = Some(families);
        } else {
            self.dns_uids.clear();
            self.dns_families = None;
        }
        if tcp.is_ok() {
            let final_dot = if dns_installed && !uids.is_empty() {
                self.want_block_dot_853
                    .then(|| self.dns.active_families(families))
                    .flatten()
            } else {
                None
            };
            let tcp_needs_fallback = self.dns.bpf_rejected() && self.tcp.using_bpf();
            if tcp_needs_fallback {
                self.pins_pending_removal = true;
                if let Err(error) = self.tcp.disable_bpf() {
                    eprintln!("rules: {error:#}");
                }
                self.try_remove_pins();
            }
            if tcp_needs_fallback || final_dot != initial_dot {
                self.tcp.set_block_dot_853(final_dot);
                let updated = self.tcp.set(uids, families, rules::Owners::Confirmed);
                if updated.is_err() {
                    if !self.dns.set(&BTreeSet::new(), families) {
                        // Best-effort netlink withdrawal if rule update already failed.
                        let _ = self.dns.withdraw();
                    }
                    self.dns_uids.clear();
                    self.dns_families = None;
                }
                return updated;
            }
        }
        tcp
    }

    /// Withdraws the lookup rules first: they need no lock, and the TCP
    /// rules may wait for one.
    pub(super) fn remove(&mut self) -> Result<()> {
        self.dns_uids.clear();
        self.dns_families = None;
        let withdrawn = self.dns.withdraw();
        let tcp = self.tcp.remove();
        let lookups = self.dns.remove();
        withdrawn.and(tcp).and(lookups)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use anyhow::bail;

    use super::*;
    use crate::rules::{Families, Owners};

    #[derive(Default)]
    struct Log {
        events: Vec<String>,
        fail_tcp_call: Option<usize>,
        tcp_calls: usize,
        dns_ok: bool,
        dns_families: Option<Families>,
        tcp_bpf: bool,
        dns_bpf: bool,
        tcp_bpf_dirty: bool,
        dns_bpf_dirty: bool,
        dns_bpf_rejected: bool,
        fail_dns_disable_bpf: bool,
        tcp_fallback_on_set: bool,
        dns_fallback_on_set: bool,
        dns_give_up_on_set: bool,
    }

    struct FakeTcp {
        log: Rc<RefCell<Log>>,
        dot: Option<Families>,
    }

    impl TcpCapture for FakeTcp {
        fn set_block_dot_853(&mut self, families: Option<Families>) {
            self.dot = families;
        }

        fn using_bpf(&self) -> bool {
            self.log.borrow().tcp_bpf
        }

        fn bpf_chains_clean(&self) -> bool {
            !self.log.borrow().tcp_bpf_dirty
        }

        fn disable_bpf(&mut self) -> Result<()> {
            let mut log = self.log.borrow_mut();
            log.tcp_bpf = false;
            log.tcp_bpf_dirty = false;
            log.events.push("tcp disable_bpf".to_owned());
            Ok(())
        }

        fn set(&mut self, uids: &BTreeSet<u32>, families: Families, _owners: Owners) -> Result<()> {
            let mut log = self.log.borrow_mut();
            log.tcp_calls += 1;
            let call = log.tcp_calls;
            if log.tcp_fallback_on_set && log.tcp_bpf {
                log.tcp_bpf = false;
            }
            log.events.push(format!(
                "tcp uids={} families={families:?} dot={:?}",
                uids.len(),
                self.dot
            ));
            if log.fail_tcp_call == Some(call) {
                bail!("tcp update failed");
            }
            Ok(())
        }

        fn remove(&mut self) -> Result<()> {
            Ok(())
        }
    }

    struct FakeDns {
        log: Rc<RefCell<Log>>,
    }

    impl DnsCapture for FakeDns {
        fn active_families(&self, requested: Families) -> Option<Families> {
            match (self.log.borrow().dns_families, requested) {
                (Some(Families::DualStack), Families::DualStack) => Some(Families::DualStack),
                (Some(_), _) => Some(Families::Ipv4),
                (None, _) => None,
            }
        }

        fn using_bpf(&self) -> bool {
            self.log.borrow().dns_bpf
        }

        fn bpf_rejected(&self) -> bool {
            self.log.borrow().dns_bpf_rejected
        }

        fn bpf_chains_clean(&self) -> bool {
            !self.log.borrow().dns_bpf_dirty
        }

        fn disable_bpf(&mut self) -> Result<()> {
            let mut log = self.log.borrow_mut();
            log.dns_bpf = false;
            log.events.push("dns disable_bpf".to_owned());
            if log.fail_dns_disable_bpf {
                log.dns_bpf_dirty = true;
                bail!("dns cleanup failed");
            }
            log.dns_bpf_dirty = false;
            Ok(())
        }

        fn set(&mut self, uids: &BTreeSet<u32>, families: Families) -> bool {
            let mut log = self.log.borrow_mut();
            if log.dns_fallback_on_set && log.dns_bpf {
                log.dns_bpf = false;
                log.dns_bpf_rejected = true;
            } else if log.dns_give_up_on_set && log.dns_bpf {
                log.dns_bpf = false;
            }
            let ok = log.dns_ok;
            log.events.push(format!(
                "dns uids={} families={families:?} ok={ok}",
                uids.len()
            ));
            ok
        }

        fn withdraw(&mut self) -> Result<()> {
            self.log.borrow_mut().events.push("dns withdraw".to_owned());
            Ok(())
        }

        fn remove(&mut self) -> Result<()> {
            Ok(())
        }
    }

    fn harness(
        dns_ok: bool,
        dns_families: Option<Families>,
    ) -> (CaptureRules<FakeTcp, FakeDns>, Rc<RefCell<Log>>) {
        let log = Rc::new(RefCell::new(Log {
            dns_ok,
            dns_families,
            ..Log::default()
        }));
        let tcp = FakeTcp {
            log: log.clone(),
            dot: None,
        };
        let dns = FakeDns { log: log.clone() };
        (CaptureRules::new(tcp, dns), log)
    }

    #[test]
    fn dot_rejection_enables_only_after_dns_capture_is_installed() {
        let (mut rules, log) = harness(true, Some(Families::DualStack));
        let uids = BTreeSet::from([10001]);
        rules.set_block_dot_853(true);
        rules
            .set(&uids, Families::DualStack, Owners::Confirmed)
            .unwrap();
        assert_eq!(
            log.borrow().events,
            [
                "tcp uids=1 families=DualStack dot=None",
                "dns uids=1 families=DualStack ok=true",
                "tcp uids=1 families=DualStack dot=Some(DualStack)",
            ]
        );
    }

    #[test]
    fn failed_dns_install_leaves_base_capture_up_without_dot_rejection() {
        let (mut rules, log) = harness(false, Some(Families::DualStack));
        let uids = BTreeSet::from([10001]);
        rules.set_block_dot_853(true);
        rules
            .set(&uids, Families::DualStack, Owners::Confirmed)
            .unwrap();
        assert_eq!(
            log.borrow().events,
            [
                "tcp uids=1 families=DualStack dot=None",
                "dns uids=1 families=DualStack ok=false",
            ]
        );
    }

    #[test]
    fn failed_dot_rollback_after_dns_failure_is_propagated() {
        let (mut rules, log) = harness(true, Some(Families::DualStack));
        let both = BTreeSet::from([10001, 10002]);
        let one = BTreeSet::from([10001]);
        rules.set_block_dot_853(true);
        rules
            .set(&both, Families::DualStack, Owners::Confirmed)
            .unwrap();

        {
            let mut state = log.borrow_mut();
            state.events.clear();
            state.dns_ok = false;
            // Call 3 is the subset update (with DoT); call 4 is the DoT rollback.
            state.fail_tcp_call = Some(4);
        }
        assert!(
            rules
                .set(&one, Families::DualStack, Owners::Confirmed)
                .is_err()
        );
        assert_eq!(
            log.borrow().events,
            [
                "tcp uids=1 families=DualStack dot=Some(DualStack)",
                "dns uids=1 families=DualStack ok=false",
                "tcp uids=1 families=DualStack dot=None",
                "dns uids=0 families=DualStack ok=false",
                "dns withdraw",
            ]
        );
    }

    #[test]
    fn failed_dot_enable_withdraws_dns_capture_so_lookups_match_tcp() {
        let (mut rules, log) = harness(true, Some(Families::DualStack));
        let uids = BTreeSet::from([10001]);
        rules.set_block_dot_853(true);
        // Call 1 installs base TCP; call 2 enables DoT after DNS succeeds.
        log.borrow_mut().fail_tcp_call = Some(2);
        assert!(
            rules
                .set(&uids, Families::DualStack, Owners::Confirmed)
                .is_err()
        );
        assert_eq!(
            log.borrow().events,
            [
                "tcp uids=1 families=DualStack dot=None",
                "dns uids=1 families=DualStack ok=true",
                "tcp uids=1 families=DualStack dot=Some(DualStack)",
                "dns uids=0 families=DualStack ok=true",
            ]
        );
    }

    #[test]
    fn tcp_bpf_fallback_switches_dns_to_owner_before_installing_lookups() {
        let (mut rules, log) = harness(true, Some(Families::DualStack));
        {
            let mut state = log.borrow_mut();
            state.tcp_bpf = true;
            state.dns_bpf = true;
            state.tcp_fallback_on_set = true;
        }
        let uids = BTreeSet::from([10001]);
        rules
            .set(&uids, Families::DualStack, Owners::Confirmed)
            .unwrap();
        let state = log.borrow();
        assert!(!state.tcp_bpf);
        assert!(!state.dns_bpf);
        assert_eq!(
            state.events,
            [
                "tcp uids=1 families=DualStack dot=None",
                "dns disable_bpf",
                "dns uids=1 families=DualStack ok=true",
            ]
        );
    }

    #[test]
    fn dns_bpf_fallback_switches_tcp_to_owner_and_reapplies_capture() {
        let (mut rules, log) = harness(true, Some(Families::DualStack));
        {
            let mut state = log.borrow_mut();
            state.tcp_bpf = true;
            state.dns_bpf = true;
            state.dns_fallback_on_set = true;
        }
        let uids = BTreeSet::from([10001]);
        rules
            .set(&uids, Families::DualStack, Owners::Confirmed)
            .unwrap();
        let state = log.borrow();
        assert!(!state.tcp_bpf);
        assert!(!state.dns_bpf);
        assert_eq!(
            state.events,
            [
                "tcp uids=1 families=DualStack dot=None",
                "dns uids=1 families=DualStack ok=true",
                "tcp disable_bpf",
                "tcp uids=1 families=DualStack dot=None",
            ]
        );
        assert!(!rules.pins_pending_removal);
    }

    #[test]
    fn dns_give_up_without_bpf_rejection_leaves_tcp_bpf_running() {
        let (mut rules, log) = harness(false, Some(Families::DualStack));
        {
            let mut state = log.borrow_mut();
            state.tcp_bpf = true;
            state.dns_bpf = true;
            state.dns_give_up_on_set = true;
        }
        let uids = BTreeSet::from([10001]);
        rules
            .set(&uids, Families::DualStack, Owners::Confirmed)
            .unwrap();
        let state = log.borrow();
        assert!(state.tcp_bpf);
        assert!(!state.dns_bpf);
        assert!(!rules.pins_pending_removal);
        assert_eq!(
            state.events,
            [
                "tcp uids=1 families=DualStack dot=None",
                "dns uids=1 families=DualStack ok=false",
            ]
        );
    }

    #[test]
    fn pins_wait_until_both_sides_confirm_cleanup_and_retry_on_next_set() {
        let (mut rules, log) = harness(false, Some(Families::DualStack));
        {
            let mut state = log.borrow_mut();
            state.tcp_bpf = true;
            state.dns_bpf = true;
            state.dns_fallback_on_set = true;
            // Simulate IPv4 DNS chain cleanup failing during DNS fallback.
            state.dns_bpf_dirty = true;
        }
        let uids = BTreeSet::from([10001]);
        rules
            .set(&uids, Families::DualStack, Owners::Confirmed)
            .unwrap();
        assert!(!log.borrow().tcp_bpf);
        assert!(!log.borrow().dns_bpf);
        assert!(
            rules.pins_pending_removal,
            "pins must stay while DNS BPF chains remain dirty"
        );

        // Next set retries DNS BPF cleanup and clears pending pins once clean.
        log.borrow_mut().events.clear();
        log.borrow_mut().dns_ok = true;
        rules
            .set(&uids, Families::DualStack, Owners::Confirmed)
            .unwrap();
        assert!(!rules.pins_pending_removal);
        assert_eq!(
            log.borrow().events,
            [
                "dns disable_bpf",
                "tcp uids=1 families=DualStack dot=None",
                "dns uids=1 families=DualStack ok=true",
            ]
        );
    }
}
