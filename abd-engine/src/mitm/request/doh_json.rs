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

//! JSON DNS-over-HTTPS (`application/dns-json`, Google/Cloudflare JSON API)
//! interception and CNAME uncloaking inside decrypted connections.

use std::future::Future;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, TRANSFER_ENCODING};
use hyper::{Method, Request, Response, StatusCode};
use serde_json::{Value, json};

use super::doh::{
    BLOCKED_TTL, MAX_DOH_RESPONSE, accepts_media, has_non_identity_encoding,
    mark_rewritten_headers, query_param, read_bounded, strip_accept_encoding,
};
use super::forward::{apply_request_rewrites, send_upstream};
use super::response::empty;
use super::{Body, Shared, Upstream, trace};
use crate::dns::{self, DnsOutcome, DnsTransport, Lookup};
use crate::dns_config::BlockResponse;
use crate::mitm::upstream::ReqBody;
use crate::rewrite::RewritePlan;

const DNS_JSON_MIME: &str = "application/dns-json";
const MAX_CNAME_TARGETS: usize = 16;

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_AAAA: u16 = 28;

pub(super) struct JsonQuery {
    host: String,
    kind: u16,
}

pub(super) fn parse_request(req: &Request<Incoming>) -> Option<JsonQuery> {
    if *req.method() != Method::GET || !accepts_media(req.headers(), DNS_JSON_MIME) {
        return None;
    }
    let query = req.uri().query()?;
    let raw_name = query_param(query, "name")?;
    let trimmed = raw_name.trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let host = crate::host::canonical_authority(trimmed, "https", 443)
        .filter(|name| !name.explicit_port)?
        .host;
    let kind = match query_param(query, "type") {
        Some(raw_type) => parse_rr_type(&raw_type)?,
        None => TYPE_A,
    };
    Some(JsonQuery { host, kind })
}

pub(super) async fn handle<'a>(
    shared: &Shared,
    mut req: Request<Incoming>,
    query: JsonQuery,
    host: &str,
    rewrite: &mut RewritePlan,
    upstream: impl Future<Output = anyhow::Result<&'a Upstream>>,
) -> anyhow::Result<Response<Body>> {
    let lookup = Lookup::start_host(
        Some(&shared.ctx),
        shared.uid,
        query.host.clone(),
        query.kind,
        DnsTransport::Doh,
    );
    if shared.ctx.blocks_lookup(shared.uid, &query.host) {
        let mode = shared.ctx.dns_config().block_response;
        let (body, rcode) = blocked_json(&query.host, query.kind, mode);
        lookup.finish_rcode(DnsOutcome::Blocked, Some(rcode));
        return Ok(json_response(body));
    }
    apply_request_rewrites(req.headers_mut(), host, rewrite);
    strip_accept_encoding(req.headers_mut());
    let upstream = upstream.await?;
    let resp = match send_upstream(upstream, req.map(ReqBody::Incoming)).await {
        Ok(resp) => resp,
        Err(e) => {
            trace!(shared.ctx, "error   {} doh-json: {e}", shared.package);
            return Ok(empty(StatusCode::BAD_GATEWAY));
        }
    };
    if resp.status() != StatusCode::OK
        || !is_json_dns_response(resp.headers())
        || has_non_identity_encoding(resp.headers())
    {
        return Ok(resp.map(BodyExt::boxed));
    }
    let (mut parts, body) = resp.into_parts();
    let reply = match read_bounded(body, MAX_DOH_RESPONSE).await {
        Ok(bytes) => bytes,
        Err(_) => return Ok(empty(StatusCode::BAD_GATEWAY)),
    };
    let final_body = inspect_json_reply(shared, &query, &reply, lookup, &mut parts.headers);
    Ok(Response::from_parts(
        parts,
        Full::new(final_body)
            .map_err(|never| match never {})
            .boxed(),
    ))
}

fn inspect_json_reply(
    shared: &Shared,
    query: &JsonQuery,
    reply: &Bytes,
    lookup: Lookup,
    headers: &mut hyper::HeaderMap,
) -> Bytes {
    let parsed: Option<Value> = serde_json::from_slice(reply).ok();
    let rcode = parsed
        .as_ref()
        .and_then(|v| v.get("Status"))
        .and_then(Value::as_u64)
        .and_then(|n| u8::try_from(n).ok());
    let targets = parsed
        .as_ref()
        .map(|v| extract_cname_chain(v, &query.host))
        .unwrap_or_default();
    if !targets.is_empty() && dns::alias_blocked(&shared.ctx, shared.uid, &query.host, &targets) {
        let mode = shared.ctx.dns_config().block_response;
        let (blocked, blocked_rcode) = blocked_json(&query.host, query.kind, mode);
        lookup.finish_rcode(DnsOutcome::AliasBlocked, Some(blocked_rcode));
        mark_rewritten_headers(headers, blocked.len());
        return blocked;
    }
    lookup.finish_rcode(DnsOutcome::Reply, rcode);
    headers.remove(TRANSFER_ENCODING);
    headers.insert(CONTENT_LENGTH, HeaderValue::from(reply.len()));
    reply.clone()
}

fn is_json_dns_response(headers: &hyper::HeaderMap) -> bool {
    crate::media_type::read(headers).is_some_and(|mime| {
        mime.eq_ignore_ascii_case(DNS_JSON_MIME)
            || mime.eq_ignore_ascii_case("application/json")
            || mime.eq_ignore_ascii_case("application/x-javascript")
    })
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

fn blocked_json(host: &str, kind: u16, mode: BlockResponse) -> (Bytes, u8) {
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

fn json_response(body: Bytes) -> Response<Body> {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, DNS_JSON_MIME)
        .header(CONTENT_LENGTH, body.len())
        .header(CACHE_CONTROL, "no-store")
        .body(Full::new(body).map_err(|never| match never {}).boxed())
        .expect("fixed DoH JSON response headers")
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
