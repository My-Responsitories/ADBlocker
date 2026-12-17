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

//! Pure synchronous JSON DNS-over-HTTPS (`application/dns-json`,
//! Google/Cloudflare JSON API) query parsing, payload inspection, and
//! blocked answer synthesis.

use bytes::Bytes;
use hyper::HeaderMap;
use serde_json::{Value, json};

use super::Shared;
use crate::dns;
use crate::dns_config::BlockResponse;

pub(super) const DNS_JSON_MIME: &str = "application/dns-json";
const BLOCKED_TTL: u32 = 0;
const MAX_CNAME_TARGETS: usize = 16;

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_AAAA: u16 = 28;

pub(super) struct JsonQuery {
    pub(super) host: String,
    pub(super) kind: u16,
}

pub(super) enum JsonVerdict {
    AliasBlocked { body: Bytes, rcode: u8 },
    Reply { rcode: Option<u8>, truncated: bool },
}

pub(super) fn parse_query(raw_name: &str, raw_type: Option<&str>) -> Option<JsonQuery> {
    let host = normalize_name(raw_name)?;
    let kind = match raw_type {
        Some(raw_type) => parse_rr_type(raw_type)?,
        None => TYPE_A,
    };
    Some(JsonQuery { host, kind })
}

pub(super) fn is_response_mime(headers: &HeaderMap) -> bool {
    crate::media_type::read(headers).is_some_and(|mime| {
        mime.eq_ignore_ascii_case(DNS_JSON_MIME)
            || mime.eq_ignore_ascii_case("application/json")
            || mime.eq_ignore_ascii_case("application/x-javascript")
    })
}

pub(super) fn inspect_payload(shared: &Shared, query: &JsonQuery, reply: &[u8]) -> JsonVerdict {
    let parsed: Option<Value> = serde_json::from_slice(reply).ok();
    let rcode = parsed
        .as_ref()
        .and_then(|v| v.get("Status"))
        .and_then(Value::as_u64)
        .and_then(|n| u8::try_from(n).ok());
    let truncated = parsed
        .as_ref()
        .and_then(|v| v.get("TC"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Some(doc) = parsed.as_ref()
        && question_matches(doc, query)
    {
        let targets = extract_cname_chain(doc, &query.host);
        if !targets.is_empty() && dns::alias_blocked(&shared.ctx, shared.uid, &query.host, &targets)
        {
            let mode = shared.ctx.dns_config().block_response;
            let (body, blocked_rcode) = blocked_json(&query.host, query.kind, mode);
            return JsonVerdict::AliasBlocked {
                body,
                rcode: blocked_rcode,
            };
        }
    }
    JsonVerdict::Reply { rcode, truncated }
}

fn question_matches(doc: &Value, query: &JsonQuery) -> bool {
    let Some(questions) = doc.get("Question").and_then(Value::as_array) else {
        return false;
    };
    if questions.len() != 1 {
        return false;
    }
    let question = &questions[0];
    let name_matches = question
        .get("name")
        .and_then(Value::as_str)
        .and_then(normalize_name)
        .is_some_and(|name| name == query.host);
    let type_matches = question
        .get("type")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        == Some(query.kind);
    name_matches && type_matches
}

fn extract_cname_chain(doc: &Value, question_host: &str) -> Vec<String> {
    let Some(answers) = doc.get("Answer").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut pairs = Vec::new();
    for entry in answers {
        if entry.get("type").and_then(Value::as_u64) != Some(u64::from(TYPE_CNAME)) {
            continue;
        }
        let Some(owner) = entry
            .get("name")
            .and_then(Value::as_str)
            .and_then(normalize_name)
        else {
            continue;
        };
        let Some(target) = entry
            .get("data")
            .and_then(Value::as_str)
            .and_then(normalize_name)
        else {
            continue;
        };
        pairs.push((owner, target));
    }
    let mut targets = Vec::new();
    let mut current = question_host.to_ascii_lowercase();
    for _ in 0..MAX_CNAME_TARGETS {
        let Some((_, next)) = pairs.iter().find(|(owner, _)| *owner == current) else {
            break;
        };
        if *next == current || targets.iter().any(|seen| seen == next) {
            break;
        }
        targets.push(next.clone());
        current = next.clone();
    }
    targets
}

fn normalize_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    crate::host::canonical_authority(trimmed, "https", 443)
        .filter(|name| !name.explicit_port)
        .map(|name| name.host)
}

pub(super) fn blocked_json(host: &str, kind: u16, mode: BlockResponse) -> (Bytes, u8) {
    let rcode = match mode {
        BlockResponse::Zero => 0,
        BlockResponse::Nxdomain => 3,
        BlockResponse::Refused => 5,
    };
    let fqdn = format!("{host}.");
    let mut doc = json!({
        "Status": rcode,
        "TC": false,
        "RD": true,
        "RA": true,
        "AD": false,
        "CD": false,
        "Question": [{ "name": fqdn, "type": kind }],
    });
    if mode == BlockResponse::Zero
        && let Some(data) = match kind {
            TYPE_A => Some("0.0.0.0"),
            TYPE_AAAA => Some("::"),
            _ => None,
        }
    {
        doc["Answer"] = json!([{
            "name": fqdn,
            "type": kind,
            "TTL": BLOCKED_TTL,
            "data": data,
        }]);
    }
    let bytes = serde_json::to_vec(&doc).expect("serializing static DoH JSON answer");
    (Bytes::from(bytes), rcode)
}

fn parse_rr_type(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    if let Ok(num) = trimmed.parse::<u16>() {
        return (num > 0).then_some(num);
    }
    match trimmed.to_ascii_uppercase().as_str() {
        "A" => Some(TYPE_A),
        "NS" => Some(2),
        "CNAME" => Some(TYPE_CNAME),
        "SOA" => Some(6),
        "PTR" => Some(12),
        "MX" => Some(15),
        "TXT" => Some(16),
        "AAAA" => Some(TYPE_AAAA),
        "SRV" => Some(33),
        "SVCB" => Some(64),
        "HTTPS" => Some(65),
        "ANY" => Some(255),
        _ => None,
    }
}
