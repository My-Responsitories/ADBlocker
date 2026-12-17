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

//! One optional event for the app-facing lookup, including a local refusal
//! or an unanswered exchange. Never retain resolver addresses or raw errors.

use super::{DnsOutcome, DnsTransport, Question, TC};
use crate::live::{Audience, Hub};
use crate::protocol_types::DnsEvent;
use std::sync::Arc;
use std::time::Instant;

/// Context queries needed to attribute and emit a DNS lookup event.
pub trait LookupContext: Send + Sync + 'static {
    fn lookup_package(&self, uid: u32) -> Option<Arc<str>>;
    fn is_lookup_package(&self, uid: u32, app: &str) -> bool;
    fn live_hub(&self) -> &Hub;
}

pub struct Lookup(Option<Pending>);

struct Pending {
    ctx: Arc<dyn LookupContext>,
    uid: u32,
    app: Arc<str>,
    audience: Audience,
    host: String,
    transport: DnsTransport,
    kind: u16,
    started: Instant,
}

impl Lookup {
    pub fn start<C: LookupContext>(
        ctx: Option<&Arc<C>>,
        uid: u32,
        query: &[u8],
        transport: DnsTransport,
    ) -> Self {
        let Some(question) = Question::parse(query, false) else {
            return Self(None);
        };
        let Some(host) = question.host() else {
            return Self(None);
        };
        Self::start_host(ctx, uid, host, question.kind(), transport)
    }

    pub fn start_host<C: LookupContext>(
        ctx: Option<&Arc<C>>,
        uid: u32,
        host: String,
        kind: u16,
        transport: DnsTransport,
    ) -> Self {
        Self(ctx.and_then(|ctx| {
            let app = ctx.lookup_package(uid)?;
            let audience = ctx.live_hub().audience(&app)?;
            let ctx: Arc<dyn LookupContext> = ctx.clone();
            Some(Pending {
                ctx,
                uid,
                app,
                audience,
                host,
                transport,
                kind,
                started: Instant::now(),
            })
        }))
    }

    pub fn finish(self, outcome: DnsOutcome, answer: &[u8]) {
        let flags = answer
            .get(2..4)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]));
        let outcome = if outcome == DnsOutcome::Reply && flags.is_some_and(|flags| flags & TC != 0)
        {
            DnsOutcome::Truncated
        } else {
            outcome
        };
        self.finish_rcode(outcome, flags.map(|f| (f & 15) as u8));
    }

    pub fn finish_rcode(mut self, outcome: DnsOutcome, rcode: Option<u8>) {
        if let Some(pending) = self.0.take() {
            pending.report(outcome, rcode);
        }
    }

    pub fn cancel(mut self) {
        self.0 = None;
    }
}

impl Drop for Lookup {
    fn drop(&mut self) {
        if let Some(pending) = self.0.take() {
            pending.report(DnsOutcome::Failed, None);
        }
    }
}

impl Pending {
    fn report(self, outcome: DnsOutcome, rcode: Option<u8>) {
        if self.ctx.is_lookup_package(self.uid, &self.app) {
            self.ctx.live_hub().lookup(
                self.audience,
                &self.app,
                self.host,
                DnsEvent {
                    transport: self.transport,
                    query_type: self.kind,
                    outcome,
                    rcode,
                    elapsed_ms: u64::try_from(self.started.elapsed().as_millis())
                        .unwrap_or(u64::MAX),
                },
            );
        }
    }
}
