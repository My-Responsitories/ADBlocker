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

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use super::*;

/// A model of the kernel's rules and of the packet filter's tools.
#[derive(Default)]
struct State {
    rules: BTreeSet<Rule>,
    fwmark_rules: [bool; 2],
    chains: BTreeSet<String>,
    out_chains: BTreeSet<String>,
    jumps: BTreeSet<String>,
    staged: BTreeMap<String, String>,
    commands: Vec<String>,
    blocked: Vec<&'static str>,
    reject_bpf: BTreeSet<&'static str>,
    /// Whether somebody else deletes a chain as soon as it is listed.
    taken: bool,
}

#[derive(Clone, Default)]
struct Fake(Rc<RefCell<State>>);

impl Fake {
    fn log(&self, command: String) -> bool {
        let mut state = self.0.borrow_mut();
        let blocked = state.blocked.iter().any(|b| command.starts_with(b));
        state.commands.push(command);
        blocked
    }
}

impl Tools for Fake {
    fn run(&mut self, tool: &str, args: &[&str], input: &str) -> anyhow::Result<i32> {
        if self.log(format!("{tool} {}", args.join(" "))) {
            return Ok(4);
        }
        let mut state = self.0.borrow_mut();
        if let Some(tool) = tool.strip_suffix("-restore") {
            if input.contains("-m bpf") && state.reject_bpf.contains(tool) {
                return Ok(2);
            }
            assert!(input.contains(&format!(":{CHAIN} - [0:0]")));
            state.chains.insert(tool.to_owned());
            if input.contains(&format!(":{OUT_CHAIN} - [0:0]")) {
                state.out_chains.insert(tool.to_owned());
            }
            state.staged.insert(tool.to_owned(), input.to_owned());
            return Ok(0);
        }
        // -w 5 -t mangle <action> <chain> ...
        let target_chain = args[5];
        let jump = format!("{tool} {}", args[5..].join(" "));
        let referred = state.jumps.iter().any(|jump| {
            jump.starts_with(&format!("{tool} ")) && jump.ends_with(&format!(" -j {target_chain}"))
        });
        let taken = state.taken;
        let bucket = if target_chain == OUT_CHAIN {
            &mut state.out_chains
        } else {
            &mut state.chains
        };
        Ok(match args[4] {
            "-S" => {
                let listed = bucket.contains(tool);
                if taken {
                    bucket.remove(tool);
                }
                i32::from(!listed)
            }
            "-C" => i32::from(!state.jumps.contains(&jump)),
            "-I" => i32::from(!state.jumps.insert(jump)),
            "-D" => i32::from(!state.jumps.remove(&jump)),
            "-F" => i32::from(!bucket.contains(tool)),
            // Like the kernel, refuse a chain that a rule still jumps to.
            "-X" if referred => 1,
            "-X" => i32::from(!bucket.remove(tool)),
            other => panic!("unexpected {other}"),
        })
    }

    fn route_present(&mut self, _: Family) -> anyhow::Result<bool> {
        unreachable!("lookup rules do not read the capture route")
    }

    fn set_gate(&mut self, _: bool) -> anyhow::Result<()> {
        unreachable!("lookup rules do not use the capture gate")
    }

    fn gate_open(&mut self) -> anyhow::Result<bool> {
        unreachable!("lookup rules do not use the capture gate")
    }
}

impl Kernel for Fake {
    fn tools(&mut self) -> &mut dyn Tools {
        self
    }

    fn rule(&mut self, add: bool, rule: &Rule) -> io::Result<()> {
        let verb = if add { "add" } else { "del" };
        let family = if rule.v6 { 6 } else { 4 };
        if self.log(format!("rule {family} {verb} {rule:?}")) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut state = self.0.borrow_mut();
        if add {
            state.rules.insert(*rule);
        } else {
            state.rules.remove(rule);
        }
        Ok(())
    }

    fn fwmark_rule(&mut self, add: bool, v6: bool) -> io::Result<()> {
        let verb = if add { "add" } else { "del" };
        let family = if v6 { 6 } else { 4 };
        if self.log(format!("rule {family} {verb} fwmark")) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.0.borrow_mut().fwmark_rules[usize::from(v6)] = add;
        Ok(())
    }

    fn any_rule(&mut self, v6: bool) -> io::Result<bool> {
        let family = if v6 { 6 } else { 4 };
        if self.log(format!("rule {family} del any")) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut state = self.0.borrow_mut();
        if state.fwmark_rules[usize::from(v6)] {
            state.fwmark_rules[usize::from(v6)] = false;
            return Ok(true);
        }
        let found = state.rules.iter().find(|rule| rule.v6 == v6).copied();
        Ok(found.is_some_and(|rule| state.rules.remove(&rule)))
    }
}

fn rules(v6: bool) -> (Rules, Fake) {
    let fake = Fake::default();
    (Rules::new(Box::new(fake.clone()), 40001, v6, None), fake)
}

fn chosen() -> BTreeSet<u32> {
    BTreeSet::from([10001, 10002, 10005, 1_010_001])
}

fn position(commands: &[String], prefix: &str) -> Option<usize> {
    commands.iter().position(|c| c.starts_with(prefix))
}

#[test]
fn no_rule_or_chain_is_there_while_no_app_is_active() {
    let (mut rules, fake) = rules(true);
    rules.set(&BTreeSet::new(), Families::DualStack).unwrap();
    let state = fake.0.borrow();
    assert!(state.rules.is_empty() && state.chains.is_empty() && state.jumps.is_empty());
    assert!(state.staged.is_empty());
}

#[test]
fn each_range_of_adjacent_uids_gets_a_rule_for_each_protocol_source_and_family() {
    let (mut rules, fake) = rules(true);
    rules.set(&chosen(), Families::DualStack).unwrap();
    let state = fake.0.borrow();
    let ranges = [(10001, 10002), (10005, 10005), (1_010_001, 1_010_001)];
    let mut expected = BTreeSet::new();
    for v6 in [false, true] {
        for uids in ranges {
            for proto in [17, 6] {
                for source in [Source::Unset, Source::Anchor] {
                    expected.insert(Rule {
                        v6,
                        uids,
                        proto,
                        source,
                    });
                }
            }
        }
    }
    assert_eq!(state.rules, expected);
    assert_eq!(state.jumps.len(), 4);
    assert_eq!(state.chains.len(), 2);
}

#[test]
fn tproxy_takes_only_what_came_by_our_route_to_somewhere_else() {
    let v4 = chain(Family::V4, 40001);
    assert!(v4.contains(&format!(
        "-A {CHAIN} -s 127.0.0.1/32 ! -d 127.0.0.0/8 -p udp -j TPROXY --on-ip 127.0.0.1 --on-port 40001"
    )));
    assert!(v4.contains("-p tcp -j TPROXY --on-ip 127.0.0.1 --on-port 40001"));
    let v6 = chain(Family::V6, 40001);
    assert!(v6.contains(&format!(
        "-A {CHAIN} -s {SOURCE_V6}/128 ! -d {SOURCE_V6}/128 -p udp -j TPROXY --on-ip ::1 --on-port 40001"
    )));
    for jump in JUMPS {
        assert_eq!((jump.table, jump.from), ("mangle", "PREROUTING"));
        assert_eq!(jump.packets[..2], ["-i", "lo"]);
        assert_eq!(jump.packets[4..], ["--dport", "53"]);
    }
}

#[test]
fn tproxy_is_in_place_before_any_lookup_is_routed_here() {
    let (mut rules, fake) = rules(true);
    rules.set(&chosen(), Families::DualStack).unwrap();
    let state = fake.0.borrow();
    let last_xtables = state
        .commands
        .iter()
        .rposition(|c| c.contains("tables"))
        .unwrap();
    let first_rule = position(&state.commands, "rule 4 add").unwrap();
    assert!(last_xtables < first_rule);
}

#[test]
fn rules_a_run_before_left_are_withdrawn_before_any_is_added() {
    let (mut rules, fake) = rules(false);
    let stale = Rule {
        v6: false,
        uids: (10200, 10200),
        proto: 17,
        source: Source::Unset,
    };
    fake.0.borrow_mut().rules.insert(stale);
    rules.set(&chosen(), Families::DualStack).unwrap();
    let state = fake.0.borrow();
    assert!(!state.rules.contains(&stale));
    let withdrawn = position(&state.commands, "rule 4 del any").unwrap();
    assert!(withdrawn < position(&state.commands, "rule 4 add").unwrap());
}

#[test]
fn a_changed_selection_keeps_continuing_apps_and_adds_before_it_removes() {
    let (mut rules, fake) = rules(false);
    rules.set(&chosen(), Families::Ipv4).unwrap();
    fake.0.borrow_mut().commands.clear();
    let next = BTreeSet::from([10001, 10002, 10007]);
    rules.set(&next, Families::Ipv4).unwrap();
    let state = fake.0.borrow();
    assert!(state.commands.iter().all(|c| !c.contains("del any")));
    let added = position(&state.commands, "rule 4 add").unwrap();
    let removed = position(&state.commands, "rule 4 del").unwrap();
    assert!(added < removed);
    assert!(!state.commands.iter().any(|c| c.contains("(10001, 10002)")));
    let uids: BTreeSet<_> = state.rules.iter().map(|rule| rule.uids).collect();
    assert_eq!(uids, BTreeSet::from([(10001, 10002), (10007, 10007)]));
}

#[test]
fn an_unchanged_selection_changes_nothing() {
    let (mut rules, fake) = rules(true);
    rules.set(&chosen(), Families::DualStack).unwrap();
    let before = fake.0.borrow().commands.len();
    rules.set(&chosen(), Families::DualStack).unwrap();
    assert_eq!(fake.0.borrow().commands.len(), before);
}

#[test]
fn ipv6_lookups_are_left_alone_without_their_route_or_ipv6_capture() {
    for (v6, families) in [(false, Families::DualStack), (true, Families::Ipv4)] {
        let (mut rules, fake) = rules(v6);
        rules.set(&chosen(), families).unwrap();
        let state = fake.0.borrow();
        assert!(state.rules.iter().all(|rule| !rule.v6));
        assert!(!state.chains.contains("ip6tables"));
    }
    // IPv6 capture ending takes the IPv6 rules and chain away.
    let (mut rules, fake) = rules(true);
    rules.set(&chosen(), Families::DualStack).unwrap();
    rules.set(&chosen(), Families::Ipv4).unwrap();
    let state = fake.0.borrow();
    assert!(state.rules.iter().all(|rule| !rule.v6));
    assert!(!state.chains.contains("ip6tables"));
    assert!(state.chains.contains("iptables"));
}

#[test]
fn the_last_app_paused_takes_every_rule_and_chain_away() {
    let (mut rules, fake) = rules(true);
    rules.set(&chosen(), Families::DualStack).unwrap();
    fake.0.borrow_mut().commands.clear();
    rules.set(&BTreeSet::new(), Families::DualStack).unwrap();
    let state = fake.0.borrow();
    assert!(state.rules.is_empty() && state.chains.is_empty() && state.jumps.is_empty());
    let last_rule = state
        .commands
        .iter()
        .rposition(|c| c.starts_with("rule"))
        .unwrap();
    let first_xtables = position(&state.commands, "ip").unwrap();
    assert!(last_rule < first_xtables);
}

#[test]
fn a_failed_tproxy_update_leaves_no_lookup_routed_here() {
    let (mut rules, fake) = rules(true);
    rules
        .set(&BTreeSet::from([10001]), Families::DualStack)
        .unwrap();
    fake.0.borrow_mut().blocked = vec!["ip6tables-restore"];
    assert!(rules.set(&chosen(), Families::DualStack).is_err());
    assert!(fake.0.borrow().rules.is_empty());

    fake.0.borrow_mut().blocked.clear();
    rules.set(&chosen(), Families::DualStack).unwrap();
    assert_eq!(fake.0.borrow().rules.len(), 24);
}

#[test]
fn a_failed_rule_leaves_none_of_the_others() {
    let (mut rules, fake) = rules(false);
    fake.0.borrow_mut().blocked = vec!["rule 4 add Rule { v6: false, uids: (10005"];
    assert!(rules.set(&chosen(), Families::Ipv4).is_err());
    assert!(fake.0.borrow().rules.is_empty());
}

#[test]
fn removal_withdraws_every_rule_before_the_first_xtables_lock() {
    let (mut rules, fake) = rules(true);
    rules.set(&chosen(), Families::DualStack).unwrap();
    {
        let mut state = fake.0.borrow_mut();
        state.blocked = vec!["iptables "];
        state.commands.clear();
    }
    assert!(rules.remove().is_err());
    let state = fake.0.borrow();
    assert!(state.rules.is_empty());
    let first_xtables = position(&state.commands, "ip").unwrap();
    assert!(
        state.commands[..first_xtables]
            .iter()
            .all(|c| c.starts_with("rule"))
    );
    // The other family is cleaned up even though one is locked.
    assert!(!state.chains.contains("ip6tables"));
    assert!(state.chains.contains("iptables"));
}

#[test]
fn removal_from_nothing_known_takes_away_what_a_crashed_run_left() {
    let (mut rules, fake) = rules(true);
    {
        let mut state = fake.0.borrow_mut();
        for v6 in [false, true] {
            state.rules.insert(Rule {
                v6,
                uids: (10001, 10001),
                proto: 6,
                source: Source::Anchor,
            });
        }
        state.chains.insert("iptables".to_owned());
        state.jumps.insert(format!(
            "iptables PREROUTING -i lo -p udp --dport 53 -j {CHAIN}"
        ));
    }
    rules.remove().unwrap();
    let state = fake.0.borrow();
    assert!(state.rules.is_empty() && state.chains.is_empty() && state.jumps.is_empty());
}

#[test]
fn a_lookup_chain_a_jump_still_refers_to_is_not_reported_removed() {
    let (mut rules, fake) = rules(true);
    rules.set(&chosen(), Families::DualStack).unwrap();
    // A jump that the deletions do not match, as one made by hand.
    fake.0
        .borrow_mut()
        .jumps
        .insert(format!("iptables PREROUTING -j {CHAIN}"));
    assert!(rules.remove().is_err());
    let state = fake.0.borrow();
    assert!(state.rules.is_empty());
    assert!(state.chains.contains("iptables"));
    // The other family is cleaned up all the same.
    assert!(!state.chains.contains("ip6tables"));
}

#[test]
fn a_lookup_chain_somebody_else_deleted_meanwhile_counts_as_removed() {
    let (mut rules, fake) = rules(true);
    rules.set(&chosen(), Families::DualStack).unwrap();
    fake.0.borrow_mut().taken = true;
    rules.remove().unwrap();
    let state = fake.0.borrow();
    assert!(state.rules.is_empty() && state.chains.is_empty() && state.jumps.is_empty());
}

#[test]
fn the_tproxy_rules_go_without_touching_the_routing_rules_and_each_family_alone() {
    let (mut rules, fake) = rules(true);
    rules.set(&chosen(), Families::DualStack).unwrap();
    {
        let mut state = fake.0.borrow_mut();
        state.blocked = vec!["iptables "];
        state.commands.clear();
    }
    let [v4, v6] = remove_tproxy(&mut fake.clone());
    assert!(v4.is_err() && v6.is_ok());
    let state = fake.0.borrow();
    assert!(state.commands.iter().all(|c| !c.starts_with("rule")));
    assert_eq!(state.chains, BTreeSet::from(["iptables".to_owned()]));
    assert_eq!(state.rules.len(), 24);
}

#[derive(Default)]
struct FakeSelector {
    configs: std::sync::Mutex<BTreeMap<u32, bool>>,
    fail_set_config: std::sync::Mutex<Option<i32>>,
}

impl xtbpf::Selector for FakeSelector {
    fn sync_uids(&self, _: &BTreeSet<u32>) -> anyhow::Result<()> {
        Ok(())
    }

    fn set_config(&self, slot: u32, enabled: bool) -> anyhow::Result<()> {
        if let Some(errno) = *self.fail_set_config.lock().unwrap() {
            return Err(xtbpf::map_error(std::io::Error::from_raw_os_error(errno)))
                .context("updating xt_bpf config slot");
        }
        self.configs.lock().unwrap().insert(slot, enabled);
        Ok(())
    }
}

#[test]
fn xtbpf_dns_uses_single_fwmark_rule_and_no_restore_on_uid_updates() {
    let fake = Fake::default();
    let selector = std::sync::Arc::new(FakeSelector::default());
    let mut rules = Rules::new(
        Box::new(fake.clone()),
        40001,
        true,
        Some(XtBpf::from_selector(selector.clone())),
    );
    rules.set(&chosen(), Families::DualStack).unwrap();
    {
        let state = fake.0.borrow();
        assert!(state.rules.is_empty());
        assert_eq!(state.fwmark_rules, [true, true]);
        assert!(state.staged["iptables"].contains(xtbpf::PIN_DNS_V4));
        assert!(state.staged["ip6tables"].contains(xtbpf::PIN_DNS_V6));
        assert_eq!(state.out_chains.len(), 2);
        assert_eq!(state.chains.len(), 2);
    }
    assert_eq!(
        selector.configs.lock().unwrap().get(&xtbpf::CFG_DNS_V4),
        Some(&true)
    );
    assert_eq!(
        selector.configs.lock().unwrap().get(&xtbpf::CFG_DNS_V6),
        Some(&true)
    );

    fake.0.borrow_mut().commands.clear();
    let changed = BTreeSet::from([10001, 10099]);
    rules.set(&changed, Families::DualStack).unwrap();
    assert!(
        fake.0.borrow().commands.is_empty(),
        "unexpected commands on UID update: {:?}",
        fake.0.borrow().commands
    );

    rules.remove().unwrap();
    let state = fake.0.borrow();
    assert_eq!(state.fwmark_rules, [false, false]);
    assert!(state.chains.is_empty() && state.out_chains.is_empty() && state.jumps.is_empty());
    assert_eq!(
        selector.configs.lock().unwrap().get(&xtbpf::CFG_DNS_V4),
        Some(&false)
    );
    assert_eq!(
        selector.configs.lock().unwrap().get(&xtbpf::CFG_DNS_V6),
        Some(&false)
    );
}

#[test]
fn xtbpf_dns_falls_back_to_legacy_and_cleans_partial_chains_when_restore_rejects_bpf() {
    let fake = Fake::default();
    fake.0.borrow_mut().reject_bpf.insert("ip6tables");
    let selector = std::sync::Arc::new(FakeSelector::default());
    let mut rules = Rules::new(
        Box::new(fake.clone()),
        40001,
        true,
        Some(XtBpf::from_selector(selector.clone())),
    );
    let mode = rules.route_mode();
    assert_eq!(mode.load(), RouteMode::Marked);

    rules.set(&chosen(), Families::DualStack).unwrap();

    assert!(!rules.using_bpf());
    assert_eq!(mode.load(), RouteMode::AnchorSource);
    assert_eq!(
        selector.configs.lock().unwrap().get(&xtbpf::CFG_DNS_V4),
        Some(&false)
    );
    let state = fake.0.borrow();
    assert_eq!(state.fwmark_rules, [false, false]);
    assert!(state.out_chains.is_empty());
    assert_eq!(state.chains.len(), 2);
    assert!(!state.rules.is_empty());
    assert!(
        state
            .commands
            .iter()
            .any(|c| c.starts_with("iptables -w 5 -t mangle -X adb_dns_out")),
        "partial IPv4 BPF DNS chain should be deleted before fallback: {:?}",
        state.commands
    );
    for tool in ["iptables", "ip6tables"] {
        assert!(!state.staged[tool].contains("-m bpf"));
    }
}

#[test]
fn xtbpf_dns_fallback_fails_cleanly_when_legacy_routing_is_unsupported() {
    let fake = Fake::default();
    fake.0.borrow_mut().reject_bpf.insert("iptables");
    let selector = std::sync::Arc::new(FakeSelector::default());
    let mut rules = Rules::new(
        Box::new(fake.clone()),
        40001,
        true,
        Some(XtBpf::from_selector(selector)),
    );
    rules.set_legacy_supported(false);
    let mode = rules.route_mode();

    assert!(rules.set(&chosen(), Families::DualStack).is_err());
    assert!(!rules.using_bpf());
    assert_eq!(mode.load(), RouteMode::AnchorSource);
    let state = fake.0.borrow();
    assert!(state.rules.is_empty());
    assert_eq!(state.fwmark_rules, [false, false]);
    assert!(state.chains.is_empty() && state.out_chains.is_empty());
}

#[test]
fn xtbpf_dns_tracks_dirty_cleanup_when_ipv4_chain_removal_fails_and_retries() {
    let fake = Fake::default();
    {
        let mut state = fake.0.borrow_mut();
        state.reject_bpf.insert("ip6tables");
        // Let IPv4 restore succeed and jump link, then block IPv4 chain deletion.
        state.blocked = vec!["iptables -w 5 -t mangle -X"];
    }
    let selector = std::sync::Arc::new(FakeSelector::default());
    let mut rules = Rules::new(
        Box::new(fake.clone()),
        40001,
        true,
        Some(XtBpf::from_selector(selector)),
    );

    assert!(rules.set(&chosen(), Families::DualStack).is_err());
    assert!(!rules.using_bpf());
    assert!(rules.bpf_rejected());
    assert!(!rules.bpf_chains_clean());
    assert!(fake.0.borrow().out_chains.contains("iptables"));

    // Unblock IPv4 cleanup; retrying disable_bpf removes the leftover chain.
    fake.0.borrow_mut().blocked.clear();
    rules.disable_bpf().unwrap();
    assert!(rules.bpf_chains_clean());
    assert!(fake.0.borrow().out_chains.is_empty());
}

#[test]
fn xtbpf_dns_falls_back_to_legacy_on_permanent_map_write_error() {
    let fake = Fake::default();
    let selector = std::sync::Arc::new(FakeSelector::default());
    *selector.fail_set_config.lock().unwrap() = Some(libc::EPERM);
    let mut rules = Rules::new(
        Box::new(fake.clone()),
        40001,
        true,
        Some(XtBpf::from_selector(selector)),
    );

    rules.set(&chosen(), Families::DualStack).unwrap();
    assert!(!rules.using_bpf());
    assert!(rules.bpf_rejected());
    assert!(rules.bpf_chains_clean());
    assert_eq!(rules.route_mode().load(), RouteMode::AnchorSource);
    let state = fake.0.borrow();
    assert!(state.out_chains.is_empty());
    assert!(!state.rules.is_empty());
}
