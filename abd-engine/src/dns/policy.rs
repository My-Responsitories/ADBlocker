// Copyright (C) 2026 My-Responsitories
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

//! Policy hooks used to decide whether a DNS query or CNAME alias is blocked.

use std::sync::Arc;

use super::{Question, cname_targets};
use crate::dns_config::BlockResponse;

/// Host and CNAME policy queries needed to answer or filter a DNS message.
pub trait Policy {
    fn dns_block_response(&self) -> BlockResponse;
    fn cname_uncloaking(&self) -> bool;
    fn blocks_lookup(&self, uid: u32, host: &str) -> bool;
    fn allows_host(&self, uid: u32, host: &str) -> bool;
    fn blocks_alias(&self, uid: u32, target: &str) -> bool;
}

impl<T: Policy + ?Sized> Policy for Arc<T> {
    fn dns_block_response(&self) -> BlockResponse {
        (**self).dns_block_response()
    }

    fn cname_uncloaking(&self) -> bool {
        (**self).cname_uncloaking()
    }

    fn blocks_lookup(&self, uid: u32, host: &str) -> bool {
        (**self).blocks_lookup(uid, host)
    }

    fn allows_host(&self, uid: u32, host: &str) -> bool {
        (**self).allows_host(uid, host)
    }

    fn blocks_alias(&self, uid: u32, target: &str) -> bool {
        (**self).blocks_alias(uid, target)
    }
}

/// The answer to `question` for the filtered app of `uid` when the rules
/// block the host it asks about, valid for `ttl` seconds; none when the
/// app is not filtered, the host is trusted, or nothing blocks it.
pub fn blocked_answer(
    policy: &impl Policy,
    uid: u32,
    question: &Question<'_>,
    ttl: u32,
) -> Option<Vec<u8>> {
    let host = question.host()?;
    let mode = policy.dns_block_response();
    policy
        .blocks_lookup(uid, &host)
        .then(|| question.local_answer_with(ttl, false, mode))
}

/// Whether any CNAME target in `targets` blocks `host` for `uid` when CNAME
/// uncloaking is enabled and `host` is neither trusted nor temporarily allowed.
pub fn alias_blocked(policy: &impl Policy, uid: u32, host: &str, targets: &[String]) -> bool {
    if !policy.cname_uncloaking() || policy.allows_host(uid, host) {
        return false;
    }
    targets
        .iter()
        .any(|target| policy.blocks_alias(uid, target))
}

/// Inspects an upstream DNS response for CNAME cloaking targets. If CNAME
/// uncloaking is enabled, the queried host is not explicitly trusted, and any
/// CNAME alias reachable from the queried host is blocked for `uid`, returns a
/// synthesized block answer for the original question.
pub fn filter_reply(
    policy: &impl Policy,
    uid: u32,
    question: &Question<'_>,
    reply: &[u8],
    ttl: u32,
) -> Option<Vec<u8>> {
    if !policy.cname_uncloaking() {
        return None;
    }
    let host = question.host()?;
    let targets = cname_targets(reply, &host);
    alias_blocked(policy, uid, &host, &targets)
        .then(|| question.local_answer_with(ttl, false, policy.dns_block_response()))
}
