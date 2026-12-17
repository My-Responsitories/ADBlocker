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

use std::io::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use flate2::Compression;
use flate2::write::GzEncoder;
use hyper::header::{
    ACCEPT, ACCEPT_ENCODING, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, HeaderValue, SET_COOKIE,
};
use serde_json::{Value, json};

use super::*;
use crate::dns::Question;
use crate::dns_config::{BlockResponse, DnsConfig};
use crate::protocol_types::{TemporaryCommand, TemporaryMode};

const DNS_MESSAGE: &str = "application/dns-message";
const DNS_JSON: &str = "application/dns-json";

fn dns_query(id: u16, host: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn wire_name(host: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in host.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn dns_reply_with_cname(query: &[u8], alias: &str, addr: [u8; 4]) -> Vec<u8> {
    let q = Question::parse(query, false).unwrap();
    let cname = wire_name(alias);
    let mut out = Vec::new();
    out.extend_from_slice(&q.id());
    out.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00]);
    out.extend_from_slice(q.name());
    out.extend_from_slice(&q.kind().to_be_bytes());
    out.extend_from_slice(&q.class().to_be_bytes());
    // CNAME record
    out.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01]);
    out.extend_from_slice(&300u32.to_be_bytes());
    out.extend_from_slice(&(cname.len() as u16).to_be_bytes());
    out.extend_from_slice(&cname);
    // A record for alias
    out.extend_from_slice(&cname);
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    out.extend_from_slice(&300u32.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&addr);
    out
}

fn dns_reply_a(query: &[u8], addr: [u8; 4]) -> Vec<u8> {
    let q = Question::parse(query, false).unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(&q.id());
    out.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
    out.extend_from_slice(q.name());
    out.extend_from_slice(&q.kind().to_be_bytes());
    out.extend_from_slice(&q.class().to_be_bytes());
    out.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
    out.extend_from_slice(&300u32.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&addr);
    out
}

fn answer_wire_for(query: &[u8]) -> Option<Vec<u8>> {
    let q = Question::parse(query, false)?;
    let host = q.host()?;
    if host == "cloaked.test" {
        Some(dns_reply_with_cname(query, "ads.test", [203, 0, 113, 9]))
    } else {
        Some(dns_reply_a(query, [203, 0, 113, 7]))
    }
}

fn json_fixture(query: &str) -> Response<Full<Bytes>> {
    let mut name = "";
    for pair in query.split('&') {
        if let Some(("name", value)) = pair.split_once('=') {
            name = value;
        }
    }
    let fqdn = format!("{}.", name.trim_end_matches('.'));
    let doc = if name.trim_end_matches('.') == "cloaked.test" {
        json!({
            "Status": 0,
            "TC": false,
            "RD": true,
            "RA": true,
            "Question": [{ "name": fqdn, "type": 1 }],
            "Answer": [
                { "name": fqdn, "type": 5, "TTL": 300, "data": "ads.test." },
                { "name": "ads.test.", "type": 1, "TTL": 300, "data": "203.0.113.9" }
            ]
        })
    } else {
        json!({
            "Status": 0,
            "TC": false,
            "RD": true,
            "RA": true,
            "Question": [{ "name": fqdn, "type": 1 }],
            "Answer": [
                { "name": fqdn, "type": 1, "TTL": 300, "data": "203.0.113.7" }
            ]
        })
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, DNS_JSON)
        .body(Full::new(Bytes::from(serde_json::to_vec(&doc).unwrap())))
        .unwrap()
}

pub(super) async fn handle_fixture(
    req: Request<Incoming>,
) -> std::ops::ControlFlow<Response<Full<Bytes>>, Request<Incoming>> {
    match req.uri().path() {
        "/dns-query" => handle_dns_query_fixture(req).await,
        "/resolve" if *req.method() == Method::GET => {
            std::ops::ControlFlow::Break(json_fixture(req.uri().query().unwrap_or("")))
        }
        "/review-dns" => std::ops::ControlFlow::Break(handle_review_fixture(req).await),
        "/doh-gzip" => std::ops::ControlFlow::Break(handle_gzip_fixture(req).await),
        _ => handle_edge_fixture(req).await,
    }
}

async fn handle_dns_query_fixture(
    req: Request<Incoming>,
) -> std::ops::ControlFlow<Response<Full<Bytes>>, Request<Incoming>> {
    if *req.method() == Method::POST {
        let bytes = req.into_body().collect().await.unwrap().to_bytes();
        let response = if let Some(reply) = answer_wire_for(&bytes) {
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, DNS_MESSAGE)
                .header(CACHE_CONTROL, "max-age=300")
                .body(Full::new(Bytes::from(reply)))
                .unwrap()
        } else {
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/plain")
                .body(Full::new(bytes))
                .unwrap()
        };
        return std::ops::ControlFlow::Break(response);
    }
    if *req.method() == Method::GET
        && let Some(query) = req.uri().query()
    {
        for pair in query.split('&') {
            if let Some(("dns", value)) = pair.split_once('=')
                && let Ok(bytes) = URL_SAFE_NO_PAD.decode(value.trim_end_matches('='))
                && let Some(reply) = answer_wire_for(&bytes)
            {
                return std::ops::ControlFlow::Break(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, DNS_MESSAGE)
                        .header(CACHE_CONTROL, "max-age=300")
                        .body(Full::new(Bytes::from(reply)))
                        .unwrap(),
                );
            }
        }
    }
    std::ops::ControlFlow::Continue(req)
}

async fn handle_review_fixture(req: Request<Incoming>) -> Response<Full<Bytes>> {
    let mut resp = if *req.method() == Method::POST {
        let bytes = req.into_body().collect().await.unwrap().to_bytes();
        if let Some(reply) = answer_wire_for(&bytes) {
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, DNS_MESSAGE)
                .body(Full::new(Bytes::from(reply)))
                .unwrap()
        } else {
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/plain")
                .body(Full::new(bytes))
                .unwrap()
        }
    } else {
        let mut resp = json_fixture(req.uri().query().unwrap_or(""));
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        resp
    };
    resp.headers_mut()
        .insert("x-trace", HeaderValue::from_static("secret"));
    resp.headers_mut()
        .insert(SET_COOKIE, HeaderValue::from_static("NAME=one; Path=/"));
    resp
}

async fn handle_gzip_fixture(req: Request<Incoming>) -> Response<Full<Bytes>> {
    let (mime, raw) = if *req.method() == Method::POST {
        let bytes = req.into_body().collect().await.unwrap().to_bytes();
        (DNS_MESSAGE, answer_wire_for(&bytes).unwrap())
    } else {
        let resp = json_fixture(req.uri().query().unwrap_or(""));
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (DNS_JSON, body.to_vec())
    };
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&raw).unwrap();
    let gz = enc.finish().unwrap();
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, mime)
        .header(CONTENT_ENCODING, "gzip")
        .body(Full::new(Bytes::from(gz)))
        .unwrap()
}

async fn handle_edge_fixture(
    req: Request<Incoming>,
) -> std::ops::ControlFlow<Response<Full<Bytes>>, Request<Incoming>> {
    if *req.method() != Method::GET {
        return std::ops::ControlFlow::Continue(req);
    }
    let resp = match req.uri().path() {
        "/products" => Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
            .unwrap(),
        "/echo-ae" => {
            let seen = req
                .headers()
                .get(ACCEPT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let mut resp = json_fixture(req.uri().query().unwrap_or(""));
            resp.headers_mut()
                .insert("x-seen-ae", HeaderValue::from_str(&seen).unwrap());
            resp
        }
        "/doh-zstd" => Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, DNS_JSON)
            .header(CONTENT_ENCODING, "zstd")
            .body(Full::new(Bytes::from_static(b"raw-zstd-payload")))
            .unwrap(),
        "/doh-oversized-json" => {
            let base = json_fixture(req.uri().query().unwrap_or(""))
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes();
            let mut padded = base.to_vec();
            padded.resize(65_536, b' ');
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, DNS_JSON)
                .body(Full::new(Bytes::from(padded)))
                .unwrap()
        }
        "/doh-mismatch-question" => {
            let doc = json!({
                "Status": 0,
                "TC": false,
                "RD": true,
                "RA": true,
                "Question": [{ "name": "unrelated.test.", "type": 1 }],
                "Answer": [
                    { "name": "cloaked.test.", "type": 5, "TTL": 300, "data": "ads.test." },
                    { "name": "ads.test.", "type": 1, "TTL": 300, "data": "203.0.113.9" }
                ]
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, DNS_JSON)
                .body(Full::new(Bytes::from(serde_json::to_vec(&doc).unwrap())))
                .unwrap()
        }
        "/doh-truncated-json" => {
            let doc = json!({
                "Status": 0,
                "TC": true,
                "RD": true,
                "RA": true,
                "Question": [{ "name": "good.test.", "type": 1 }],
                "Answer": []
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, DNS_JSON)
                .body(Full::new(Bytes::from(serde_json::to_vec(&doc).unwrap())))
                .unwrap()
        }
        _ => return std::ops::ControlFlow::Continue(req),
    };
    std::ops::ControlFlow::Break(resp)
}

async fn watch_events(watcher: &mut crate::live::Joined) -> Vec<Value> {
    let mut out = Vec::new();
    {
        let mut feed = std::pin::pin!(crate::live::feed(watcher, &mut out));
        std::future::poll_fn(|cx| {
            assert!(feed.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    }
    std::str::from_utf8(&out)
        .unwrap()
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect()
}

/// Forwarded DoH emits one resolver HTTP event and one inner DNS event.
async fn forwarded_doh_watch_event(watcher: &mut crate::live::Joined) -> Value {
    let events = watch_events(watcher).await;
    assert_eq!(
        events.len(),
        2,
        "expected 1 resolver HTTP event + 1 DNS event, got: {events:?}"
    );
    let mut http = Vec::new();
    let mut dns = Vec::new();
    for ev in events {
        if ev["stage"] == "dns" {
            dns.push(ev);
        } else {
            http.push(ev);
        }
    }
    assert_eq!(http.len(), 1, "expected 1 HTTP event, got: {http:?}");
    assert_eq!(dns.len(), 1, "expected 1 DNS event, got: {dns:?}");
    assert_eq!(http[0]["host"], HOST);
    assert_eq!(http[0]["verdict"], "allowed");
    dns.pop().unwrap()
}

async fn send_bytes(
    rig: &Rig,
    alpn: &[&str],
    req: Request<Full<Bytes>>,
) -> (hyper::HeaderMap, StatusCode, Bytes) {
    let tls = rig.handshake(Trust::System, alpn).await.unwrap();
    let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
    let (mut parts, body) = req.into_parts();
    if !h2 {
        let pq = parts
            .uri
            .path_and_query()
            .map_or("/", hyper::http::uri::PathAndQuery::as_str);
        parts.uri = pq.parse().unwrap();
    }
    let req = Request::from_parts(parts, body);
    let resp = if h2 {
        let (mut tx, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tx.send_request(req).await.unwrap()
    } else {
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tx.send_request(req).await.unwrap()
    };
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (headers, status, body)
}

#[tokio::test]
async fn rfc8484_post_blocks_in_place_over_h1_and_h2_and_forwards_allowed() {
    for alpn in [H1, BOTH] {
        let rig = rig(Setup {
            rules: "||ads.test^\n",
            alpn,
            ..Setup::default()
        })
        .await;
        let mut watch = rig.ctx.services.live.join(None).unwrap();

        let blocked_q = dns_query(0x1234, "ads.test", 1);
        let req = Request::post(format!("https://{HOST}/dns-query"))
            .header(hyper::header::HOST, HOST)
            .header(CONTENT_TYPE, DNS_MESSAGE)
            .header(ACCEPT, DNS_MESSAGE)
            .body(Full::new(Bytes::from(blocked_q.clone())))
            .unwrap();
        let (headers, status, body) = send_bytes(&rig, alpn, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[CONTENT_TYPE], DNS_MESSAGE);
        assert_eq!(headers[CACHE_CONTROL], "no-store");
        assert_eq!(rig.hits.load(Relaxed), 0);
        assert!(Question::parse(&blocked_q, false).unwrap().matches(&body));
        assert_eq!(&body[body.len() - 4..], &[0, 0, 0, 0]);
        let ev = only_watch_event(&mut watch).await;
        assert_eq!(ev["stage"], "dns");
        assert_eq!(ev["verdict"], "host_blocked");
        assert_eq!(ev["host"], "ads.test");
        assert_eq!(ev["dns"]["transport"], "doh");
        assert_eq!(ev["dns"]["outcome"], "blocked");
        assert_eq!(ev["dns"]["rcode"], 0);

        // Switch block mode to NXDOMAIN and verify the synthesized RCODE changes.
        *rig.ctx.selection.dns.write().unwrap() = Arc::new(DnsConfig {
            block_response: BlockResponse::Nxdomain,
            ..DnsConfig::default()
        });
        let req = Request::post(format!("https://{HOST}/dns-query"))
            .header(hyper::header::HOST, HOST)
            .header(CONTENT_TYPE, DNS_MESSAGE)
            .body(Full::new(Bytes::from(blocked_q.clone())))
            .unwrap();
        let (_, status, body) = send_bytes(&rig, alpn, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body[3] & 0x0f, 3);
        let ev = only_watch_event(&mut watch).await;
        assert_eq!(ev["dns"]["rcode"], 3);

        // Allowed POST query reaches upstream with intact wire body.
        let allowed_q = dns_query(0x5678, "good.test", 1);
        let req = Request::post(format!("https://{HOST}/dns-query"))
            .header(hyper::header::HOST, HOST)
            .header(CONTENT_TYPE, DNS_MESSAGE)
            .body(Full::new(Bytes::from(allowed_q.clone())))
            .unwrap();
        let (_, status, body) = send_bytes(&rig, alpn, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(rig.hits.load(Relaxed), 1);
        assert!(Question::parse(&allowed_q, false).unwrap().matches(&body));
        assert_eq!(&body[body.len() - 4..], &[203, 0, 113, 7]);
        let ev = forwarded_doh_watch_event(&mut watch).await;
        assert_eq!(ev["verdict"], "allowed");
        assert_eq!(ev["dns"]["transport"], "doh");
        assert_eq!(ev["dns"]["outcome"], "reply");
    }
}

#[tokio::test]
async fn rfc8484_get_and_post_uncloak_cname_answers() {
    let rig = rig(Setup {
        rules: "||ads.test^\n",
        ..Setup::default()
    })
    .await;
    *rig.ctx.selection.dns.write().unwrap() = Arc::new(DnsConfig {
        cname_uncloaking: true,
        block_response: BlockResponse::Zero,
        ..DnsConfig::default()
    });
    let mut watch = rig.ctx.services.live.join(None).unwrap();

    // GET blocked directly without hitting upstream.
    let blocked_q = dns_query(0x2222, "ads.test", 1);
    let b64 = URL_SAFE_NO_PAD.encode(&blocked_q);
    let req = Request::get(format!("https://{HOST}/dns-query?dns={b64}"))
        .header(hyper::header::HOST, HOST)
        .header(ACCEPT, DNS_MESSAGE)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (headers, status, body) = send_bytes(&rig, H1, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[CONTENT_TYPE], DNS_MESSAGE);
    assert_eq!(rig.hits.load(Relaxed), 0);
    assert_eq!(&body[body.len() - 4..], &[0, 0, 0, 0]);
    let ev = only_watch_event(&mut watch).await;
    assert_eq!(ev["dns"]["outcome"], "blocked");

    // GET CNAME-cloaked query hits upstream and is rewritten to 0.0.0.0.
    let cloaked_q = dns_query(0x3333, "cloaked.test", 1);
    let b64 = URL_SAFE_NO_PAD.encode(&cloaked_q);
    let req = Request::get(format!("https://{HOST}/dns-query?dns={b64}"))
        .header(hyper::header::HOST, HOST)
        .header(ACCEPT, DNS_MESSAGE)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (headers, status, body) = send_bytes(&rig, H1, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(rig.hits.load(Relaxed), 1);
    assert!(Question::parse(&cloaked_q, false).unwrap().matches(&body));
    assert_eq!(&body[body.len() - 4..], &[0, 0, 0, 0]);
    let ev = forwarded_doh_watch_event(&mut watch).await;
    assert_eq!(ev["verdict"], "host_blocked");
    assert_eq!(ev["dns"]["transport"], "doh");
    assert_eq!(ev["dns"]["outcome"], "alias_blocked");

    // POST CNAME-cloaked query is also rewritten.
    let req = Request::post(format!("https://{HOST}/dns-query"))
        .header(hyper::header::HOST, HOST)
        .header(CONTENT_TYPE, DNS_MESSAGE)
        .body(Full::new(Bytes::from(cloaked_q.clone())))
        .unwrap();
    let (headers, status, body) = send_bytes(&rig, H1, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(rig.hits.load(Relaxed), 2);
    assert_eq!(&body[body.len() - 4..], &[0, 0, 0, 0]);
    let ev = forwarded_doh_watch_event(&mut watch).await;
    assert_eq!(ev["dns"]["outcome"], "alias_blocked");
}

#[tokio::test]
async fn rfc8484_malformed_post_fails_open_to_upstream() {
    let rig = rig(Setup {
        rules: "||ads.test^\n",
        ..Setup::default()
    })
    .await;
    let raw = Bytes::from_static(b"not-a-dns-wire-message");
    let req = Request::post(format!("https://{HOST}/dns-query"))
        .header(hyper::header::HOST, HOST)
        .header(CONTENT_TYPE, DNS_MESSAGE)
        .body(Full::new(raw.clone()))
        .unwrap();
    let (_, status, body) = send_bytes(&rig, H1, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, raw);
    assert_eq!(rig.hits.load(Relaxed), 1);
}

#[tokio::test]
async fn dns_json_blocks_passes_and_uncloaks_cnames() {
    let rig = rig(Setup {
        rules: "||ads.test^\n",
        ..Setup::default()
    })
    .await;
    *rig.ctx.selection.dns.write().unwrap() = Arc::new(DnsConfig {
        cname_uncloaking: true,
        block_response: BlockResponse::Zero,
        ..DnsConfig::default()
    });
    let mut watch = rig.ctx.services.live.join(None).unwrap();

    // Blocked A query returns 0.0.0.0 with TTL 0.
    let req = Request::get(format!("https://{HOST}/resolve?name=ads.test&type=A"))
        .header(hyper::header::HOST, HOST)
        .header(ACCEPT, DNS_JSON)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (headers, status, body) = send_bytes(&rig, H1, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[CONTENT_TYPE], DNS_JSON);
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(rig.hits.load(Relaxed), 0);
    let doc: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(doc["Status"], 0);
    assert_eq!(doc["Answer"][0]["data"], "0.0.0.0");
    assert_eq!(doc["Answer"][0]["TTL"], 0);
    let ev = only_watch_event(&mut watch).await;
    assert_eq!(ev["dns"]["transport"], "doh");
    assert_eq!(ev["dns"]["outcome"], "blocked");
    assert_eq!(ev["dns"]["query_type"], 1);

    // Blocked AAAA query with Refused mode returns Status 5 and no Answer.
    *rig.ctx.selection.dns.write().unwrap() = Arc::new(DnsConfig {
        cname_uncloaking: true,
        block_response: BlockResponse::Refused,
        ..DnsConfig::default()
    });
    let req = Request::get(format!("https://{HOST}/resolve?name=ads.test&type=AAAA"))
        .header(hyper::header::HOST, HOST)
        .header(ACCEPT, DNS_JSON)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (_, status, body) = send_bytes(&rig, H1, req).await;
    assert_eq!(status, StatusCode::OK);
    let doc: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(doc["Status"], 5);
    assert!(doc.get("Answer").is_none());
    let ev = only_watch_event(&mut watch).await;
    assert_eq!(ev["dns"]["query_type"], 28);
    assert_eq!(ev["dns"]["rcode"], 5);

    // Allowed JSON DoH query forwards cleanly.
    let req = Request::get(format!("https://{HOST}/resolve?name=good.test&type=1"))
        .header(hyper::header::HOST, HOST)
        .header(ACCEPT, DNS_JSON)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (_, status, body) = send_bytes(&rig, H1, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rig.hits.load(Relaxed), 1);
    let doc: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(doc["Answer"][0]["data"], "203.0.113.7");
    let ev = forwarded_doh_watch_event(&mut watch).await;
    assert_eq!(ev["dns"]["outcome"], "reply");

    // CNAME-cloaked JSON DoH query is rewritten.
    let req = Request::get(format!("https://{HOST}/resolve?name=cloaked.test&type=A"))
        .header(hyper::header::HOST, HOST)
        .header(ACCEPT, DNS_JSON)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (headers, status, body) = send_bytes(&rig, H1, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(rig.hits.load(Relaxed), 2);
    let doc: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(doc["Status"], 5);
    let ev = forwarded_doh_watch_event(&mut watch).await;
    assert_eq!(ev["dns"]["outcome"], "alias_blocked");
}

#[tokio::test]
async fn doh_respects_temporary_host_and_path_grants() {
    let rig = rig(Setup {
        rules: "||ads.test^\n",
        ..Setup::default()
    })
    .await;
    let query = dns_query(0x9999, "ads.test", 1);

    // A path-level temporary grant defers DNS blocking so the HTTPS path can be judged.
    rig.ctx
        .temporary(TemporaryCommand::Grant {
            app: PACKAGE.into(),
            host: "ads.test".into(),
            mode: TemporaryMode::AllowPath,
            address: Some("https://ads.test/ok".into()),
            minutes: 5,
        })
        .unwrap();
    let req = Request::post(format!("https://{HOST}/dns-query"))
        .header(hyper::header::HOST, HOST)
        .header(CONTENT_TYPE, DNS_MESSAGE)
        .body(Full::new(Bytes::from(query.clone())))
        .unwrap();
    let (_, status, body) = send_bytes(&rig, H1, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rig.hits.load(Relaxed), 1);
    assert_eq!(&body[body.len() - 4..], &[203, 0, 113, 7]);
}

#[tokio::test]
async fn url_rule_blocking_resolver_runs_before_doh_over_h1_and_h2() {
    for alpn in [H1, BOTH] {
        let rig = rig(Setup {
            rules: "||site.test/resolve^\n||ads.test^\n",
            alpn,
            ..Setup::default()
        })
        .await;

        // JSON DoH request to a blocked resolver path returns 403 and never hits upstream.
        let req = Request::get(format!("https://{HOST}/resolve?name=good.test&type=A"))
            .header(hyper::header::HOST, HOST)
            .header(ACCEPT, DNS_JSON)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (_, status, _) = send_bytes(&rig, alpn, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(rig.hits.load(Relaxed), 0);

        // RFC 8484 GET and POST requests to the same blocked resolver path also return 403.
        let query = dns_query(0x4242, "good.test", 1);
        let b64 = URL_SAFE_NO_PAD.encode(&query);
        let get_req = Request::get(format!("https://{HOST}/resolve?dns={b64}"))
            .header(hyper::header::HOST, HOST)
            .header(ACCEPT, DNS_MESSAGE)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (_, status, _) = send_bytes(&rig, alpn, get_req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(rig.hits.load(Relaxed), 0);

        let post_req = Request::post(format!("https://{HOST}/resolve"))
            .header(hyper::header::HOST, HOST)
            .header(CONTENT_TYPE, DNS_MESSAGE)
            .header(ACCEPT, DNS_MESSAGE)
            .body(Full::new(Bytes::from(query)))
            .unwrap();
        let (_, status, _) = send_bytes(&rig, alpn, post_req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(rig.hits.load(Relaxed), 0);

        // An allowed resolver path still applies DNS filtering to the DoH query.
        let allowed_path = Request::post(format!("https://{HOST}/dns-query"))
            .header(hyper::header::HOST, HOST)
            .header(CONTENT_TYPE, DNS_MESSAGE)
            .body(Full::new(Bytes::from(dns_query(0x4243, "ads.test", 1))))
            .unwrap();
        let (_, status, body) = send_bytes(&rig, alpn, allowed_path).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(rig.hits.load(Relaxed), 0);
        assert_eq!(&body[body.len() - 4..], &[0, 0, 0, 0]);
    }
}

#[tokio::test]
async fn plain_http_does_not_trigger_doh_when_url_filtering_is_off() {
    let (rig, server) = plain_rig(Setup {
        rules: "||ads.test^\n",
        ..Setup::default()
    })
    .await;
    rig.ctx.selection.url_filtering.store(false, Relaxed);

    let origin = tokio::spawn(async move {
        let (mut stream, _) = server.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf).await.unwrap();
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-json\r\nContent-Length: 15\r\nConnection: close\r\n\r\norigin-plain-ok",
            )
            .await
            .unwrap();
    });

    let mut app = TcpStream::connect(rig.proxy).await.unwrap();
    app.write_all(
        b"GET /resolve?name=ads.test&type=A HTTP/1.1\r\nHost: site.test\r\nAccept: application/dns-json\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let response = plain_response(app).await;
    origin.await.unwrap();
    assert!(response.ends_with("origin-plain-ok"), "got: {response}");
}

#[tokio::test]
async fn response_stage_url_rules_and_header_cookie_rewrites_apply_to_doh() {
    // PendingVerdict ($xmlhttprequest inferred from application/json response) blocks with 403.
    for alpn in [H1, BOTH] {
        let rig = rig(Setup {
            rules: "||site.test/review-dns$xmlhttprequest\n",
            alpn,
            ..Setup::default()
        })
        .await;
        let mut watch = rig.ctx.services.live.join(None).unwrap();
        let req = Request::get(format!("https://{HOST}/review-dns?name=good.test&type=A"))
            .header(hyper::header::HOST, HOST)
            .header(ACCEPT, DNS_JSON)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (_, status, _) = send_bytes(&rig, alpn, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let ev = only_watch_event(&mut watch).await;
        assert_ne!(ev["stage"], "dns");
        assert_eq!(ev["host"], HOST);
        assert_eq!(ev["verdict"], "blocked");
    }

    // $removeheader and $cookie apply to JSON DoH, wire DoH, and passthrough responses.
    let rig = rig(Setup {
        rules: "||site.test/review-dns$removeheader=x-trace\n||site.test/review-dns$cookie=NAME\n",
        ..Setup::default()
    })
    .await;

    let json_req = Request::get(format!("https://{HOST}/review-dns?name=good.test&type=A"))
        .header(hyper::header::HOST, HOST)
        .header(ACCEPT, DNS_JSON)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (headers, status, _) = send_bytes(&rig, H1, json_req).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-trace"));
    assert!(!headers.contains_key(SET_COOKIE));

    let wire_req = Request::post(format!("https://{HOST}/review-dns"))
        .header(hyper::header::HOST, HOST)
        .header(CONTENT_TYPE, DNS_MESSAGE)
        .body(Full::new(Bytes::from(dns_query(0x5151, "good.test", 1))))
        .unwrap();
    let (headers, status, _) = send_bytes(&rig, H1, wire_req).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("x-trace"));
    assert!(!headers.contains_key(SET_COOKIE));

    let passthrough_req = Request::post(format!("https://{HOST}/review-dns"))
        .header(hyper::header::HOST, HOST)
        .header(CONTENT_TYPE, DNS_MESSAGE)
        .body(Full::new(Bytes::from_static(b"not-a-dns-packet")))
        .unwrap();
    let (headers, status, body) = send_bytes(&rig, H1, passthrough_req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"not-a-dns-packet");
    assert!(!headers.contains_key("x-trace"));
    assert!(!headers.contains_key(SET_COOKIE));
}

#[tokio::test]
async fn accept_header_with_zero_quality_does_not_trigger_doh() {
    let rig = rig(Setup {
        rules: "||ads.test^\n",
        ..Setup::default()
    })
    .await;
    let req = Request::get(format!("https://{HOST}/products?name=ads.test"))
        .header(hyper::header::HOST, HOST)
        .header(ACCEPT, "application/json, application/dns-json;q=0")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (_, status, body) = send_bytes(&rig, H1, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rig.hits.load(Relaxed), 1);
    assert_eq!(body.as_ref(), br#"{"ok":true}"#);
}

#[tokio::test]
async fn oversized_chunked_wire_post_passes_through_unchanged() {
    let rig = rig(Setup {
        rules: "||ads.test^\n",
        ..Setup::default()
    })
    .await;
    let mut padded = dns_query(0x6161, "good.test", 1);
    padded.resize(4224, 0);

    // Content-Length path passes through.
    let req = Request::post(format!("https://{HOST}/dns-query"))
        .header(hyper::header::HOST, HOST)
        .header(CONTENT_TYPE, DNS_MESSAGE)
        .body(Full::new(Bytes::from(padded.clone())))
        .unwrap();
    let (_, status, body) = send_bytes(&rig, H1, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[body.len() - 4..], &[203, 0, 113, 7]);

    // Chunked transfer encoding over HTTP/1.1 also passes through (not 413).
    let mut tls = rig.handshake(Trust::System, H1).await.unwrap();
    let head = format!(
        "POST /dns-query HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: {DNS_MESSAGE}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(head.as_bytes()).await.unwrap();
    for chunk in padded.chunks(1024) {
        tls.write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
            .await
            .unwrap();
        tls.write_all(chunk).await.unwrap();
        tls.write_all(b"\r\n").await.unwrap();
    }
    tls.write_all(b"0\r\n\r\n").await.unwrap();
    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).await.unwrap();
    assert!(raw.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert_eq!(rig.hits.load(Relaxed), 2);
}

#[tokio::test]
async fn oversized_json_doh_response_passes_through_unchanged() {
    let rig = rig(Setup::default()).await;
    let mut watch = rig.ctx.services.live.join(None).unwrap();

    let req = Request::get(format!(
        "https://{HOST}/doh-oversized-json?name=good.test&type=A"
    ))
    .header(hyper::header::HOST, HOST)
    .header(ACCEPT, DNS_JSON)
    .body(Full::new(Bytes::new()))
    .unwrap();
    let (_, status, body) = send_bytes(&rig, H1, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.len(), 65_536);
    let ev = forwarded_doh_watch_event(&mut watch).await;
    assert_eq!(ev["dns"]["outcome"], "reply");
}

#[tokio::test]
async fn accept_encoding_forbidding_identity_is_preserved() {
    let rig = rig(Setup::default()).await;
    let req = Request::get(format!("https://{HOST}/echo-ae?name=good.test&type=A"))
        .header(hyper::header::HOST, HOST)
        .header(ACCEPT, DNS_JSON)
        .header(ACCEPT_ENCODING, "gzip, identity;q=0")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (headers, status, _) = send_bytes(&rig, H1, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-seen-ae"], "gzip, identity;q=0");
}

#[tokio::test]
async fn compressed_doh_responses_decode_for_uncloaking_and_passthrough_records_reply() {
    let rig = rig(Setup {
        rules: "||ads.test^\n",
        ..Setup::default()
    })
    .await;
    *rig.ctx.selection.dns.write().unwrap() = Arc::new(DnsConfig {
        cname_uncloaking: true,
        ..DnsConfig::default()
    });
    let mut watch = rig.ctx.services.live.join(None).unwrap();

    // Gzipped wire CNAME cloaking is decoded and blocked.
    let wire_req = Request::post(format!("https://{HOST}/doh-gzip"))
        .header(hyper::header::HOST, HOST)
        .header(CONTENT_TYPE, DNS_MESSAGE)
        .header(ACCEPT_ENCODING, "gzip")
        .body(Full::new(Bytes::from(dns_query(0x7171, "cloaked.test", 1))))
        .unwrap();
    let (_, status, body) = send_bytes(&rig, H1, wire_req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[body.len() - 4..], &[0, 0, 0, 0]);
    let ev = forwarded_doh_watch_event(&mut watch).await;
    assert_eq!(ev["dns"]["outcome"], "alias_blocked");

    // Gzipped JSON CNAME cloaking is decoded and blocked.
    let json_cloaked = Request::get(format!("https://{HOST}/doh-gzip?name=cloaked.test&type=A"))
        .header(hyper::header::HOST, HOST)
        .header(ACCEPT, DNS_JSON)
        .header(ACCEPT_ENCODING, "gzip")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (_, status, body) = send_bytes(&rig, H1, json_cloaked).await;
    assert_eq!(status, StatusCode::OK);
    let doc: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(doc["Answer"][0]["data"], "0.0.0.0");
    let ev = forwarded_doh_watch_event(&mut watch).await;
    assert_eq!(ev["dns"]["outcome"], "alias_blocked");

    // Allowed gzipped JSON response records reply, not failed.
    let json_good = Request::get(format!("https://{HOST}/doh-gzip?name=good.test&type=A"))
        .header(hyper::header::HOST, HOST)
        .header(ACCEPT, DNS_JSON)
        .header(ACCEPT_ENCODING, "gzip")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (_, status, _) = send_bytes(&rig, H1, json_good).await;
    assert_eq!(status, StatusCode::OK);
    let ev = forwarded_doh_watch_event(&mut watch).await;
    assert_eq!(ev["dns"]["outcome"], "reply");

    // Unsupported encoding (zstd) passes through unchanged and records reply, not failed.
    let zstd_req = Request::get(format!("https://{HOST}/doh-zstd?name=good.test&type=A"))
        .header(hyper::header::HOST, HOST)
        .header(ACCEPT, DNS_JSON)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (headers, status, body) = send_bytes(&rig, H1, zstd_req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[CONTENT_ENCODING], "zstd");
    assert_eq!(body.as_ref(), b"raw-zstd-payload");
    let ev = forwarded_doh_watch_event(&mut watch).await;
    assert_eq!(ev["dns"]["outcome"], "reply");
}

#[tokio::test]
async fn json_doh_skips_alias_blocking_on_mismatched_question_and_reports_truncated() {
    let rig = rig(Setup {
        rules: "||ads.test^\n",
        ..Setup::default()
    })
    .await;
    *rig.ctx.selection.dns.write().unwrap() = Arc::new(DnsConfig {
        cname_uncloaking: true,
        ..DnsConfig::default()
    });
    let mut watch = rig.ctx.services.live.join(None).unwrap();

    // Returned Question is unrelated.test -> skip alias blocking even though Answer has CNAME.
    let mismatch = Request::get(format!(
        "https://{HOST}/doh-mismatch-question?name=cloaked.test&type=A"
    ))
    .header(hyper::header::HOST, HOST)
    .header(ACCEPT, DNS_JSON)
    .body(Full::new(Bytes::new()))
    .unwrap();
    let (_, status, body) = send_bytes(&rig, H1, mismatch).await;
    assert_eq!(status, StatusCode::OK);
    let doc: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(doc["Question"][0]["name"], "unrelated.test.");
    assert_eq!(doc["Answer"][1]["data"], "203.0.113.9");
    let ev = forwarded_doh_watch_event(&mut watch).await;
    assert_eq!(ev["dns"]["outcome"], "reply");

    // TC: true reports truncated in Activity.
    let truncated = Request::get(format!(
        "https://{HOST}/doh-truncated-json?name=good.test&type=A"
    ))
    .header(hyper::header::HOST, HOST)
    .header(ACCEPT, DNS_JSON)
    .body(Full::new(Bytes::new()))
    .unwrap();
    let (_, status, _) = send_bytes(&rig, H1, truncated).await;
    assert_eq!(status, StatusCode::OK);
    let ev = forwarded_doh_watch_event(&mut watch).await;
    assert_eq!(ev["dns"]["outcome"], "truncated");
}
