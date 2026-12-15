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

use std::future::Future;
use std::sync::Arc;

use http_body_util::BodyExt;
use hyper::body::{Body as _, Incoming};
use hyper::header::{CONNECTION, CONTENT_SECURITY_POLICY, HeaderValue, UPGRADE};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;

use super::judgement::{MatchedRequest, RequestDecision, RequestKind, response_kind};
use super::response::{empty, hide, hiding_for};
use super::{Body, Shared, Upstream, trace};
use crate::filter::Filters;
use crate::limits::{BLOCKED_DRAIN_WAIT, MAX_BLOCKED_DRAIN};
use crate::mitm::upstream::{LINGER_TIME, ReqBody};
use crate::relay;
use crate::rewrite::RewritePlan;
use crate::rule::action::{cookie, html};
use crate::stealth;

/// If forwarding ends without a response head, keep the request-side verdict.
struct PendingVerdict<'a> {
    request: &'a MatchedRequest<'a>,
    decision: Option<RequestDecision<'a>>,
}

impl PendingVerdict<'_> {
    fn finish(
        mut self,
        inferred: RequestKind,
        rewrite: &mut RewritePlan,
    ) -> Option<Response<Body>> {
        let request = self.request;
        // As in AdGuard, the request has already been sent before its response reveals the type.
        let (mut decision, selected) = request.evaluate(inferred, false);
        decision.stage = crate::protocol_types::Stage::Response;
        self.decision = None;
        if decision.blocked {
            return Some(request.blocked(decision));
        }
        rewrite.body.actions = selected.body.actions;
        rewrite.response_headers = selected.response_headers;
        rewrite.csp = selected.csp;
        rewrite.cookies = selected.cookies;
        request.record(&decision);
        None
    }
}

impl Drop for PendingVerdict<'_> {
    fn drop(&mut self) {
        if let Some(decision) = &self.decision {
            self.request.record(decision);
        }
    }
}

pub(super) async fn send<'a>(
    shared: &Shared,
    filters: &Arc<Filters>,
    req: Request<Incoming>,
    kind: RequestKind,
    url: &str,
    (judged, mut rewrite): (
        Option<(&MatchedRequest<'_>, RequestDecision<'_>)>,
        RewritePlan,
    ),
    upstream: impl Future<Output = anyhow::Result<&'a Upstream>>,
) -> anyhow::Result<Response<Body>> {
    // An error opening the upstream ends the connection before any HTTP response.
    let upstream = upstream.await?;
    let host = judged.as_ref().map_or("", |(request, _)| request.host);
    let browser_url = judged
        .as_ref()
        .map_or(url, |(request, _)| request.original_url);
    let pending = judged.and_then(|(request, decision)| match decision.kind {
        RequestKind::Known(_) => {
            request.record(&decision);
            None
        }
        RequestKind::Assumed => Some(PendingVerdict {
            request,
            decision: Some(decision),
        }),
    });
    let hiding = hiding_for(shared, filters, &req, url, browser_url, kind.as_str());
    rewrite.ask_for_identity |= hiding.is_some();
    let (response, allow_transform) = forward_response(
        shared,
        upstream,
        req,
        (url, host),
        rewrite,
        pending,
        hiding.is_some(),
    )
    .await;
    Ok(hide(filters, response, hiding.filter(|_| allow_transform)).await)
}

async fn forward_response(
    shared: &Shared,
    upstream: &Upstream,
    mut req: Request<Incoming>,
    (url, host): (&str, &str),
    mut rewrite: RewritePlan,
    pending: Option<PendingVerdict<'_>>,
    hiding_active: bool,
) -> (Response<Body>, bool) {
    let req_no_transform = crate::encoding::has_no_transform(req.headers());
    let allow_decode = !crate::encoding::forbids_identity(req.headers()) && !req_no_transform;
    if rewrite.ask_for_identity && allow_decode {
        crate::encoding::cap_accept_encoding(req.headers_mut());
    }
    // A WebSocket starts as a request asking to switch protocols; once the
    // server agrees the two connections are joined and no longer read.
    let connect_tunnel = shared.https.is_none() && req.method() == Method::CONNECT;
    let app_upgrade = (connect_tunnel || req.headers().contains_key(UPGRADE))
        .then(|| hyper::upgrade::on(&mut req));
    let stealth = rewrite.stealth;
    apply_request_rewrites(req.headers_mut(), host, &mut rewrite);
    let mut resp = match send_upstream(upstream, req.map(ReqBody::Incoming)).await {
        Ok(response) => response,
        Err(e) => {
            let Shared { ctx, package, .. } = shared;
            trace!(ctx, "error   {package} {url}: {e}");
            return (empty(StatusCode::BAD_GATEWAY), false);
        }
    };
    let mime = crate::media_type::read(resp.headers());
    let is_html = mime.is_some_and(html::takes);
    let xhtml = mime.is_some_and(|mime| mime.eq_ignore_ascii_case("application/xhtml+xml"));
    let csp_document = pending.is_none() || is_html;
    // Read Cache-Control: no-transform from the original response before any
    // response-header removal rule runs, and gate all body transforms with it.
    let allow_transform = !req_no_transform && !crate::encoding::has_no_transform(resp.headers());
    // A protocol switch has no response representation to classify.
    if let Some(pending) = pending
        && resp.status() != StatusCode::SWITCHING_PROTOCOLS
        && let Some(kind) = response_kind(resp.headers())
        && let Some(blocked) = pending.finish(kind, &mut rewrite)
    {
        return (finish_block(upstream, resp, blocked).await, false);
    }
    join_upgrade(shared, &mut resp, app_upgrade, connect_tunnel);
    let html =
        (allow_transform && is_html && !rewrite.body.html.is_empty()).then(|| html::Action {
            rules: std::mem::take(&mut rewrite.body.html),
            charset: crate::html::transport_charset(resp.headers()).map(str::to_owned),
            xhtml,
        });
    // The verdict, upgrade handling and HTML charset use the original head.
    // Remove headers before the body rewrite and cosmetic code use the head
    // for the app. Content-Type, framing, encoding and CSP are protected.
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        if csp_document && let Some(csp) = rewrite.csp.take() {
            resp.headers_mut().append(CONTENT_SECURITY_POLICY, csp);
        }
        for name in rewrite.response_headers.drain(..) {
            resp.headers_mut().remove(name);
        }
        cookie::response(resp.headers_mut(), rewrite.cookie_rules());
        stealth::apply_response_headers(stealth, resp.headers_mut());
    }
    if !allow_transform {
        return (resp.map(BodyExt::boxed), false);
    }
    let resp = decode_if_needed(
        resp,
        &rewrite.body.actions,
        html.as_ref(),
        hiding_active,
        allow_decode,
    )
    .await;
    (
        crate::rewrite::wrap(resp, rewrite.body.actions, html, url),
        true,
    )
}

async fn decode_if_needed(
    resp: Response<Incoming>,
    actions: &[Arc<crate::rule::action::ResponseAction>],
    html: Option<&html::Action>,
    hiding_active: bool,
    allow_decode: bool,
) -> Response<Body> {
    let needs_decode = allow_decode
        && !crate::encoding::has_no_transform(resp.headers())
        && (crate::rewrite::takes_for_decode(&resp, actions, html)
            || (hiding_active && crate::cosmetic::takes_for_decode(&resp)));
    if needs_decode
        && let crate::encoding::ContentEncoding::Supported(codings) =
            crate::encoding::parse_content_encoding(resp.headers())
    {
        return crate::encoding::decompress(resp, codings).await;
    }
    resp.map(BodyExt::boxed)
}

async fn finish_block(
    upstream: &Upstream,
    withheld: Response<Incoming>,
    mut reply: Response<Body>,
) -> Response<Body> {
    let closing = withheld.headers().get_all(CONNECTION).iter().any(|value| {
        value.to_str().is_ok_and(|text| {
            text.split(',')
                .any(|token| token.trim_ascii().eq_ignore_ascii_case("close"))
        })
    });
    let drained = !closing
        && tokio::time::timeout(BLOCKED_DRAIN_WAIT, drain(withheld.into_body()))
            .await
            .unwrap_or(false);
    // Each app connection has one verified upstream and shares its lifetime.
    // Tell HTTP/1 clients to reconnect if that upstream cannot be reused.
    // HTTP/2 can discard the body by resetting just its stream.
    if !drained && matches!(upstream, Upstream::H1(_)) {
        reply
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    reply
}

async fn drain(mut body: Incoming) -> bool {
    let mut left = MAX_BLOCKED_DRAIN;
    while body.size_hint().lower() <= left as u64 {
        match body.frame().await {
            Some(Ok(frame)) => {
                let bytes = frame.data_ref().map_or(0, bytes::Bytes::len);
                let Some(remaining) = left.checked_sub(bytes) else {
                    return false;
                };
                left = remaining;
            }
            None => return true,
            Some(Err(_)) => return false,
        }
    }
    false
}

pub(super) fn apply_request_rewrites(
    headers: &mut hyper::HeaderMap,
    host: &str,
    rewrite: &mut RewritePlan,
) {
    let stealth = rewrite.stealth;
    cookie::request(headers, rewrite.cookie_rules());
    stealth::apply_request_headers(stealth, headers, host);
    for name in rewrite.request_headers.drain(..) {
        headers.remove(name);
    }
}

pub(super) async fn send_upstream(
    upstream: &Upstream,
    req: Request<ReqBody>,
) -> Result<Response<Incoming>, hyper::Error> {
    match upstream {
        Upstream::H2(tx) => tx.clone().send_request(req).await,
        Upstream::H1(tx) => {
            let mut tx = tx.lock().await;
            // Until the previous response has been read to its end.
            match tx.ready().await {
                Ok(()) => tx.send_request(req).await,
                Err(e) => Err(e),
            }
        }
    }
}

fn join_upgrade(
    shared: &Shared,
    resp: &mut Response<Incoming>,
    app_upgrade: Option<hyper::upgrade::OnUpgrade>,
    connect_tunnel: bool,
) {
    if (resp.status() == StatusCode::SWITCHING_PROTOCOLS
        || (connect_tunnel && resp.status().is_success()))
        && let Some(app_upgrade) = app_upgrade
    {
        let server_upgrade = hyper::upgrade::on(resp);
        let joined = tokio::spawn(async move {
            if let (Ok(app), Ok(server)) = tokio::join!(app_upgrade, server_upgrade) {
                relay::join_streams(TokioIo::new(app), TokioIo::new(server), LINGER_TIME).await;
            }
        });
        *shared.tunnel.lock().unwrap() = Some(joined);
    }
}

pub(in crate::mitm) async fn finish_tunnel(shared: &Shared) {
    let tunnel = shared.tunnel.lock().unwrap().take();
    if let Some(tunnel) = tunnel {
        let _ = tunnel.await;
    }
}
