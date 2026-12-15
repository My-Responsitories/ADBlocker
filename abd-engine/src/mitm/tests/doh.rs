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

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hyper::header::{ACCEPT, CACHE_CONTROL, CONTENT_TYPE};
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
    let path = req.uri().path();
    if path == "/dns-query" && *req.method() == Method::POST {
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
    if path == "/dns-query"
        && *req.method() == Method::GET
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
    if path == "/resolve" && *req.method() == Method::GET {
        return std::ops::ControlFlow::Break(json_fixture(req.uri().query().unwrap_or("")));
    }
    std::ops::ControlFlow::Continue(req)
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
        let ev = only_watch_event(&mut watch).await;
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
    let ev = only_watch_event(&mut watch).await;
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
    let ev = only_watch_event(&mut watch).await;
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
    let ev = only_watch_event(&mut watch).await;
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
    let ev = only_watch_event(&mut watch).await;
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
