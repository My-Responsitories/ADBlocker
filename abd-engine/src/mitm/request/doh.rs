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

//! In-flight DNS-over-HTTPS (RFC 8484 wire format and `application/dns-json`)
//! filtering inside decrypted HTTP/1.1 and HTTP/2 connections.
//!
//! Blocked queries receive a valid HTTP `200 OK` DoH response synthesized from
//! the user's DNS block response setting (`0.0.0.0`/`::`, `NXDOMAIN`, or
//! `REFUSED`) instead of an HTTP error or connection reset. Allowed queries
//! are forwarded to the app's DoH server and checked for CNAME cloaking.

use std::borrow::Cow;
use std::future::Future;
use std::ops::ControlFlow;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::{Body as _, Incoming};
use hyper::header::{
    ACCEPT, ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG,
    EXPIRES, HeaderMap, HeaderValue, LAST_MODIFIED, TRANSFER_ENCODING,
};
use hyper::{Method, Request, Response, StatusCode};

use super::forward::{apply_request_rewrites, send_upstream};
use super::response::empty;
use super::{Body, Shared, Upstream, trace};
use crate::dns::{self, DnsOutcome, DnsTransport, Lookup, Question};
use crate::mitm::upstream::ReqBody;
use crate::rewrite::RewritePlan;

pub(super) const BLOCKED_TTL: u32 = 0;
pub(super) const DOH_BODY_WAIT: Duration = Duration::from_secs(5);
const DNS_MESSAGE_MIME: &str = "application/dns-message";
const MAX_DOH_QUERY: usize = 4096;
const MAX_DOH_QUERY_B64: usize = 5600;
pub(super) const MAX_DOH_RESPONSE: usize = 65_535;

/// Intercepts RFC 8484 wire DoH and `application/dns-json` requests on
/// filtered connections. Returns `ControlFlow::Continue((req, upstream))`
/// untouched when the request is not a recognized DoH query.
pub(super) async fn try_handle<'a, F>(
    shared: &Shared,
    req: Request<Incoming>,
    host: &str,
    rewrite: &mut RewritePlan,
    upstream: F,
) -> ControlFlow<anyhow::Result<Response<Body>>, (Request<Incoming>, F)>
where
    F: Future<Output = anyhow::Result<&'a Upstream>>,
{
    if is_wire_post(&req) {
        return ControlFlow::Break(handle_wire_post(shared, req, host, rewrite, upstream).await);
    }
    if let Some(wire) = extract_wire_get(&req) {
        return ControlFlow::Break(
            handle_wire_get(shared, req, wire, host, rewrite, upstream).await,
        );
    }
    ControlFlow::Continue((req, upstream))
}

fn is_wire_post(req: &Request<Incoming>) -> bool {
    if *req.method() != Method::POST {
        return false;
    }
    if !crate::media_type::read(req.headers())
        .is_some_and(|mime| mime.eq_ignore_ascii_case(DNS_MESSAGE_MIME))
    {
        return false;
    }
    let declared = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    if declared.is_some_and(|len| len > MAX_DOH_QUERY as u64) {
        return false;
    }
    req.body().size_hint().lower() <= MAX_DOH_QUERY as u64
}

fn extract_wire_get(req: &Request<Incoming>) -> Option<Bytes> {
    if *req.method() != Method::GET {
        return None;
    }
    let is_doh =
        accepts_media(req.headers(), DNS_MESSAGE_MIME) || req.uri().path().ends_with("/dns-query");
    if !is_doh {
        return None;
    }
    let raw = query_param(req.uri().query()?, "dns")?;
    let trimmed = raw.trim_end_matches('=');
    if trimmed.is_empty() || trimmed.len() > MAX_DOH_QUERY_B64 {
        return None;
    }
    let wire = URL_SAFE_NO_PAD.decode(trimmed).ok()?;
    if wire.len() > MAX_DOH_QUERY {
        return None;
    }
    Question::parse(&wire, false)?.host()?;
    Some(Bytes::from(wire))
}

async fn handle_wire_post<'a>(
    shared: &Shared,
    req: Request<Incoming>,
    host: &str,
    rewrite: &mut RewritePlan,
    upstream: impl Future<Output = anyhow::Result<&'a Upstream>>,
) -> anyhow::Result<Response<Body>> {
    let (mut parts, body) = req.into_parts();
    let wire = match read_bounded(body, MAX_DOH_QUERY).await {
        Ok(bytes) => bytes,
        Err(status) => return Ok(empty(status)),
    };
    parts.headers.remove(TRANSFER_ENCODING);
    parts
        .headers
        .insert(CONTENT_LENGTH, HeaderValue::from(wire.len()));
    let Some(question) = Question::parse(&wire, false) else {
        apply_request_rewrites(&mut parts.headers, host, rewrite);
        let forwarded = Request::from_parts(parts, ReqBody::Full(Full::new(wire)));
        return forward_passthrough(shared, forwarded, upstream).await;
    };
    let lookup = Lookup::start(Some(&shared.ctx), shared.uid, &wire, DnsTransport::Doh);
    if let Some(answer) = dns::blocked_answer(&shared.ctx, shared.uid, &question, BLOCKED_TTL) {
        lookup.finish(DnsOutcome::Blocked, &answer);
        return Ok(wire_response(Bytes::from(answer)));
    }
    apply_request_rewrites(&mut parts.headers, host, rewrite);
    strip_accept_encoding(&mut parts.headers);
    let forwarded = Request::from_parts(parts, ReqBody::Full(Full::new(wire.clone())));
    forward_wire_and_inspect(shared, forwarded, &wire, lookup, upstream).await
}

async fn handle_wire_get<'a>(
    shared: &Shared,
    mut req: Request<Incoming>,
    wire: Bytes,
    host: &str,
    rewrite: &mut RewritePlan,
    upstream: impl Future<Output = anyhow::Result<&'a Upstream>>,
) -> anyhow::Result<Response<Body>> {
    let Some(question) = Question::parse(&wire, false) else {
        apply_request_rewrites(req.headers_mut(), host, rewrite);
        return forward_passthrough(shared, req.map(ReqBody::Incoming), upstream).await;
    };
    let lookup = Lookup::start(Some(&shared.ctx), shared.uid, &wire, DnsTransport::Doh);
    if let Some(answer) = dns::blocked_answer(&shared.ctx, shared.uid, &question, BLOCKED_TTL) {
        lookup.finish(DnsOutcome::Blocked, &answer);
        return Ok(wire_response(Bytes::from(answer)));
    }
    apply_request_rewrites(req.headers_mut(), host, rewrite);
    strip_accept_encoding(req.headers_mut());
    forward_wire_and_inspect(shared, req.map(ReqBody::Incoming), &wire, lookup, upstream).await
}

async fn forward_wire_and_inspect<'a>(
    shared: &Shared,
    req: Request<ReqBody>,
    wire_query: &[u8],
    lookup: Lookup,
    upstream: impl Future<Output = anyhow::Result<&'a Upstream>>,
) -> anyhow::Result<Response<Body>> {
    let upstream = upstream.await?;
    let resp = match send_upstream(upstream, req).await {
        Ok(resp) => resp,
        Err(e) => {
            trace!(shared.ctx, "error   {} doh: {e}", shared.package);
            return Ok(empty(StatusCode::BAD_GATEWAY));
        }
    };
    if resp.status() != StatusCode::OK
        || !crate::media_type::read(resp.headers())
            .is_some_and(|mime| mime.eq_ignore_ascii_case(DNS_MESSAGE_MIME))
        || has_non_identity_encoding(resp.headers())
    {
        return Ok(resp.map(BodyExt::boxed));
    }
    let (mut parts, body) = resp.into_parts();
    let reply = match read_bounded(body, MAX_DOH_RESPONSE).await {
        Ok(bytes) => bytes,
        Err(_) => return Ok(empty(StatusCode::BAD_GATEWAY)),
    };
    let final_body = if let Some(question) = Question::parse(wire_query, false)
        && question.matches(&reply)
        && let Some(blocked) =
            dns::filter_reply(&shared.ctx, shared.uid, &question, &reply, BLOCKED_TTL)
    {
        lookup.finish(DnsOutcome::AliasBlocked, &blocked);
        mark_rewritten_headers(&mut parts.headers, blocked.len());
        Bytes::from(blocked)
    } else {
        lookup.finish(DnsOutcome::Reply, &reply);
        parts.headers.remove(TRANSFER_ENCODING);
        parts
            .headers
            .insert(CONTENT_LENGTH, HeaderValue::from(reply.len()));
        reply
    };
    Ok(Response::from_parts(
        parts,
        Full::new(final_body)
            .map_err(|never| match never {})
            .boxed(),
    ))
}

async fn forward_passthrough<'a>(
    shared: &Shared,
    req: Request<ReqBody>,
    upstream: impl Future<Output = anyhow::Result<&'a Upstream>>,
) -> anyhow::Result<Response<Body>> {
    let upstream = upstream.await?;
    match send_upstream(upstream, req).await {
        Ok(resp) => Ok(resp.map(BodyExt::boxed)),
        Err(e) => {
            trace!(shared.ctx, "error   {} doh: {e}", shared.package);
            Ok(empty(StatusCode::BAD_GATEWAY))
        }
    }
}

fn wire_response(body: Bytes) -> Response<Body> {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, DNS_MESSAGE_MIME)
        .header(CONTENT_LENGTH, body.len())
        .header(CACHE_CONTROL, "no-store")
        .body(Full::new(body).map_err(|never| match never {}).boxed())
        .expect("fixed DoH response headers")
}

pub(super) fn mark_rewritten_headers(headers: &mut HeaderMap, len: usize) {
    headers.remove(TRANSFER_ENCODING);
    headers.remove(ETAG);
    headers.remove(LAST_MODIFIED);
    headers.remove(EXPIRES);
    headers.insert(CONTENT_LENGTH, HeaderValue::from(len));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

pub(super) fn strip_accept_encoding(headers: &mut HeaderMap) {
    if !crate::encoding::has_no_transform(headers) {
        headers.remove(ACCEPT_ENCODING);
    }
}

pub(super) fn has_non_identity_encoding(headers: &HeaderMap) -> bool {
    headers.get_all(CONTENT_ENCODING).iter().any(|value| {
        value.to_str().map_or(true, |text| {
            text.split(',')
                .map(str::trim)
                .filter(|token| !token.is_empty())
                .any(|token| !token.eq_ignore_ascii_case("identity"))
        })
    })
}

pub(super) async fn read_bounded(body: Incoming, limit: usize) -> Result<Bytes, StatusCode> {
    match tokio::time::timeout(DOH_BODY_WAIT, Limited::new(body, limit).collect()).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(err)) if err.is::<LengthLimitError>() => Err(StatusCode::PAYLOAD_TOO_LARGE),
        Ok(Err(_)) => Err(StatusCode::BAD_REQUEST),
        Err(_) => Err(StatusCode::REQUEST_TIMEOUT),
    }
}

pub(super) fn accepts_media(headers: &HeaderMap, target: &str) -> bool {
    headers.get_all(ACCEPT).iter().any(|value| {
        value.to_str().is_ok_and(|text| {
            text.split(',').any(|item| {
                item.split(';')
                    .next()
                    .is_some_and(|mime| mime.trim().eq_ignore_ascii_case(target))
            })
        })
    })
}

pub(super) fn query_param<'a>(query: &'a str, key: &str) -> Option<Cow<'a, str>> {
    for pair in query.split('&') {
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        if name == key {
            return percent_decode(value);
        }
    }
    None
}

fn percent_decode(input: &str) -> Option<Cow<'_, str>> {
    if !input.as_bytes().contains(&b'%') {
        return Some(Cow::Borrowed(input));
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = hex_val(*bytes.get(i + 1)?)?;
            let lo = hex_val(*bytes.get(i + 2)?)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok().map(Cow::Owned)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
