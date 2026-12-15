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

//! The DNS messages of a filtered app, whoever brought them: the one
//! question a query asks is read, judged by the host rules and the trusted
//! sites, and answered here when the rules block it. Everything else about
//! a query, and every answer, belongs to the app and its resolver.

mod observation;
mod policy;
pub use crate::protocol_types::{DnsOutcome, DnsTransport};
pub use observation::{Lookup, LookupContext};
pub use policy::{Policy, alias_blocked, blocked_answer, filter_reply};
use std::io;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::dns_config::BlockResponse;

pub const HEADER: usize = 12;
const QR: u16 = 0x8000;
const OPCODE: u16 = 0x7800;
const TC: u16 = 0x0200;
const RECURSION_DESIRED: u16 = 0x0100;
const RECURSION_AVAILABLE: u16 = 0x0080;
const CHECKING_DISABLED: u16 = 0x0010;
const RCODE_SERVFAIL: u16 = 2;
const RCODE_NXDOMAIN: u16 = 3;
const RCODE_REFUSED: u16 = 5;
const A: u16 = 1;
const CNAME: u16 = 5;
const AAAA: u16 = 28;
const OPT: u16 = 41;
const MIN_UDP_DNS: usize = 512;
const MAX_CNAME_TARGETS: usize = 16;
const MAX_POINTER_HOPS: usize = 16;

/// The single question of a standard query or of its response.
pub struct Question<'a> {
    id: [u8; 2],
    flags: u16,
    name: &'a [u8],
    kind: u16,
    class: u16,
    wire: &'a [u8],
}

impl<'a> Question<'a> {
    /// The question of `message`, if it is a standard query (`response`
    /// false) or response (`response` true) with exactly one question whose
    /// name is uncompressed and made of host name characters.
    pub fn parse(message: &'a [u8], response: bool) -> Option<Self> {
        let header = message.get(..HEADER)?;
        let flags = u16::from_be_bytes(header[2..4].try_into().ok()?);
        ((flags & QR != 0) == response && flags & OPCODE == 0 && header[4..6] == [0, 1])
            .then_some(())?;
        let question = &message[HEADER..];
        let mut offset = 0;
        loop {
            let len = usize::from(*question.get(offset)?);
            offset += 1;
            if len == 0 {
                break;
            }
            // A question must fit as an uncompressed name, including its terminator.
            if len > 63 || offset + len >= 255 {
                return None;
            }
            let label = question.get(offset..offset + len)?;
            if !label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
            {
                return None;
            }
            offset += len;
        }
        let fields = question.get(offset..offset + 4)?;
        Some(Self {
            id: header[..2].try_into().ok()?,
            flags,
            name: &question[..offset],
            kind: u16::from_be_bytes(fields[..2].try_into().ok()?),
            class: u16::from_be_bytes(fields[2..].try_into().ok()?),
            wire: &question[..offset + 4],
        })
    }

    /// The transaction ID.
    pub fn id(&self) -> [u8; 2] {
        self.id
    }

    /// The name as it is on the wire, terminator included.
    pub fn name(&self) -> &'a [u8] {
        self.name
    }

    pub fn kind(&self) -> u16 {
        self.kind
    }

    pub fn class(&self) -> u16 {
        self.class
    }

    /// The name asked about, in lower case, for a question the rules can
    /// judge: of class IN, and not of the root.
    pub fn host(&self) -> Option<String> {
        if self.class != 1 || self.name == [0] {
            return None;
        }
        let mut name = self.name;
        let mut host = String::with_capacity(name.len());
        while name != [0] {
            let len = usize::from(name[0]);
            let label = std::str::from_utf8(&name[1..1 + len]).ok()?;
            if !host.is_empty() {
                host.push('.');
            }
            host.push_str(label);
            name = &name[1 + len..];
        }
        Some(crate::host::canonical_authority(&host, "https", 443)?.host)
    }

    /// Whether `answer` is a response to this question: the same
    /// transaction and the same question, the name in any case.
    pub fn matches(&self, answer: &[u8]) -> bool {
        Question::parse(answer, true).is_some_and(|response| {
            self.id == response.id
                && self.kind == response.kind
                && self.class == response.class
                && self.name.eq_ignore_ascii_case(response.name)
        })
    }

    /// The answer given here: the unspecified address for an A or AAAA
    /// question, and no records for any other, valid for `ttl` seconds.
    /// A truncated one has no records and asks the client to retry over TCP.
    pub fn local_answer(&self, ttl: u32, truncated: bool) -> Vec<u8> {
        self.local_answer_with(ttl, truncated, BlockResponse::Zero)
    }

    /// Synthesizes a blocked response according to `mode` (`0.0.0.0`/`::`,
    /// `NXDOMAIN`, or `REFUSED`).
    pub fn local_answer_with(&self, ttl: u32, truncated: bool, mode: BlockResponse) -> Vec<u8> {
        let rcode = if truncated {
            0
        } else {
            match mode {
                BlockResponse::Zero => 0,
                BlockResponse::Nxdomain => RCODE_NXDOMAIN,
                BlockResponse::Refused => RCODE_REFUSED,
            }
        };
        let data: &[u8] = match (truncated, mode, self.kind) {
            (false, BlockResponse::Zero, A) => &[0; 4],
            (false, BlockResponse::Zero, AAAA) => &[0; 16],
            _ => &[],
        };
        let mut result = Vec::with_capacity(HEADER + self.wire.len() + 12 + data.len());
        let flags = QR
            | RECURSION_AVAILABLE
            | (self.flags & (RECURSION_DESIRED | CHECKING_DISABLED))
            | if truncated { TC } else { 0 }
            | rcode;
        result.extend_from_slice(&self.id);
        result.extend_from_slice(&flags.to_be_bytes());
        result.extend_from_slice(&[0, 1, 0, u8::from(!data.is_empty()), 0, 0, 0, 0]);
        result.extend_from_slice(self.wire);
        if !data.is_empty() {
            result.extend_from_slice(&[0xc0, HEADER as u8]);
            result.extend_from_slice(&self.kind.to_be_bytes());
            result.extend_from_slice(&self.class.to_be_bytes());
            result.extend_from_slice(&ttl.to_be_bytes());
            result.extend_from_slice(&(data.len() as u16).to_be_bytes());
            result.extend_from_slice(data);
        }
        result
    }
}

/// Synthesizes a SERVFAIL response for `request` when the configured encrypted
/// upstream cannot be reached, so clients fail promptly instead of hanging.
pub fn servfail(request: &[u8]) -> Option<Vec<u8>> {
    let question = Question::parse(request, false)?;
    let mut result = Vec::with_capacity(HEADER + question.wire.len());
    let flags = QR
        | RECURSION_AVAILABLE
        | (question.flags & (RECURSION_DESIRED | CHECKING_DISABLED))
        | RCODE_SERVFAIL;
    result.extend_from_slice(&question.id);
    result.extend_from_slice(&flags.to_be_bytes());
    result.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    result.extend_from_slice(question.wire);
    Some(result)
}

/// Returns the client's advertised EDNS0 UDP payload size (at least 512 bytes),
/// or 512 when no valid OPT record is present in `query`.
pub fn edns_udp_size(query: &[u8]) -> usize {
    let Some(header) = query.get(..HEADER) else {
        return MIN_UDP_DNS;
    };
    let qd = u16::from_be_bytes([header[4], header[5]]);
    let an = u16::from_be_bytes([header[6], header[7]]);
    let ns = u16::from_be_bytes([header[8], header[9]]);
    let ar = u16::from_be_bytes([header[10], header[11]]);
    if ar == 0 {
        return MIN_UDP_DNS;
    }
    let mut pos = HEADER;
    for _ in 0..qd {
        let Some(next) = skip_name(query, pos) else {
            return MIN_UDP_DNS;
        };
        pos = next.saturating_add(4);
    }
    for _ in 0..(usize::from(an) + usize::from(ns)) {
        let Some(next) = skip_rr(query, pos) else {
            return MIN_UDP_DNS;
        };
        pos = next;
    }
    for _ in 0..ar {
        let Some(next) = skip_name(query, pos) else {
            return MIN_UDP_DNS;
        };
        let Some(rr) = query.get(next..next + 10) else {
            return MIN_UDP_DNS;
        };
        let rtype = u16::from_be_bytes([rr[0], rr[1]]);
        let rclass = u16::from_be_bytes([rr[2], rr[3]]);
        let rdlen = usize::from(u16::from_be_bytes([rr[8], rr[9]]));
        if rtype == OPT {
            return usize::from(rclass).max(MIN_UDP_DNS);
        }
        let Some(end) = next.checked_add(10).and_then(|p| p.checked_add(rdlen)) else {
            return MIN_UDP_DNS;
        };
        if end > query.len() {
            return MIN_UDP_DNS;
        }
        pos = end;
    }
    MIN_UDP_DNS
}

/// Zeros out TTLs of all non-OPT records in `reply` so Android's shared netd
/// cache does not serve a selected app's custom resolver answer to unselected apps.
pub fn zero_ttls(reply: &mut [u8]) {
    let Some(header) = reply.get(..HEADER) else {
        return;
    };
    let qd = u16::from_be_bytes([header[4], header[5]]);
    let rr_total = usize::from(u16::from_be_bytes([header[6], header[7]]))
        + usize::from(u16::from_be_bytes([header[8], header[9]]))
        + usize::from(u16::from_be_bytes([header[10], header[11]]));
    let mut pos = HEADER;
    for _ in 0..qd {
        let Some(next) = skip_name(reply, pos) else {
            return;
        };
        pos = next.saturating_add(4);
        if pos > reply.len() {
            return;
        }
    }
    for _ in 0..rr_total {
        let Some(next) = skip_name(reply, pos) else {
            return;
        };
        if next + 10 > reply.len() {
            return;
        }
        let rtype = u16::from_be_bytes([reply[next], reply[next + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([reply[next + 8], reply[next + 9]]));
        let Some(end) = next.checked_add(10).and_then(|p| p.checked_add(rdlen)) else {
            return;
        };
        if end > reply.len() {
            return;
        }
        if rtype != OPT {
            reply[next + 4..next + 8].copy_from_slice(&[0; 4]);
        }
        pos = end;
    }
}

fn skip_rr(msg: &[u8], pos: usize) -> Option<usize> {
    let next = skip_name(msg, pos)?;
    let rr = msg.get(next..next + 10)?;
    let rdlen = usize::from(u16::from_be_bytes([rr[8], rr[9]]));
    let end = next.checked_add(10)?.checked_add(rdlen)?;
    (end <= msg.len()).then_some(end)
}

/// Extracts canonical hostnames of class-IN CNAME records in the Answer section
/// of `reply` that are reachable along the alias chain starting at `question_host`.
pub fn cname_targets(reply: &[u8], question_host: &str) -> Vec<String> {
    let Some(header) = reply.get(..HEADER) else {
        return Vec::new();
    };
    let flags = u16::from_be_bytes([header[2], header[3]]);
    if flags & QR == 0 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([header[4], header[5]]);
    let ancount = u16::from_be_bytes([header[6], header[7]]);
    if ancount == 0 {
        return Vec::new();
    }
    let mut pos = HEADER;
    for _ in 0..qdcount {
        let Some(next) = skip_name(reply, pos) else {
            return Vec::new();
        };
        pos = next.saturating_add(4);
        if pos > reply.len() {
            return Vec::new();
        }
    }
    let mut pairs: Vec<(String, String)> = Vec::new();
    for _ in 0..ancount {
        if pairs.len() >= MAX_CNAME_TARGETS {
            break;
        }
        let owner = decode_name(reply, pos, reply.len());
        let Some(next) = skip_name(reply, pos) else {
            break;
        };
        let Some(rr) = reply.get(next..next + 10) else {
            break;
        };
        let rtype = u16::from_be_bytes([rr[0], rr[1]]);
        let rclass = u16::from_be_bytes([rr[2], rr[3]]);
        let rdlen = usize::from(u16::from_be_bytes([rr[8], rr[9]]));
        let rdata_start = next + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            break;
        };
        if rdata_end > reply.len() {
            break;
        }
        if rtype == CNAME
            && rclass == 1
            && let (Some(owner), Some((target, consumed_end))) =
                (owner, decode_name_bounded(reply, rdata_start, rdata_end))
            && consumed_end == rdata_end
        {
            pairs.push((owner, target));
        }
        pos = rdata_end;
    }
    let mut chain = Vec::new();
    let mut current = question_host.to_ascii_lowercase();
    for _ in 0..pairs.len() {
        let Some((_, target)) = pairs.iter().find(|(owner, _)| *owner == current) else {
            break;
        };
        if chain.iter().any(|seen| seen == target) {
            break;
        }
        chain.push(target.clone());
        current = target.clone();
    }
    chain
}

fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    let mut walked = 0usize;
    loop {
        let len = usize::from(*msg.get(pos)?);
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            return (pos + 2 <= msg.len()).then_some(pos + 2);
        }
        if len & 0xc0 != 0 || len > 63 {
            return None;
        }
        walked += 1 + len;
        if walked > 255 {
            return None;
        }
        pos = pos.checked_add(1 + len)?;
        if pos > msg.len() {
            return None;
        }
    }
}

fn decode_name(msg: &[u8], pos: usize, max_end: usize) -> Option<String> {
    decode_name_bounded(msg, pos, max_end).map(|(name, _)| name)
}

fn decode_name_bounded(msg: &[u8], mut pos: usize, rdata_end: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut hops = 0usize;
    let mut bytes = 0usize;
    let mut jumped = false;
    let mut wire_end = pos;
    loop {
        if !jumped && pos >= rdata_end {
            return None;
        }
        let len = usize::from(*msg.get(pos)?);
        if len == 0 {
            if !jumped {
                wire_end = pos + 1;
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if !jumped {
                if pos + 2 > rdata_end {
                    return None;
                }
                wire_end = pos + 2;
                jumped = true;
            }
            hops += 1;
            if hops > MAX_POINTER_HOPS {
                return None;
            }
            let b2 = usize::from(*msg.get(pos + 1)?);
            let target = ((len & 0x3f) << 8) | b2;
            if target >= msg.len() {
                return None;
            }
            pos = target;
            continue;
        }
        if len & 0xc0 != 0 || len > 63 {
            return None;
        }
        let label_end = pos.checked_add(1)?.checked_add(len)?;
        if !jumped && label_end > rdata_end {
            return None;
        }
        let label = msg.get(pos + 1..label_end)?;
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return None;
        }
        bytes += 1 + len;
        if bytes >= 255 {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(std::str::from_utf8(label).ok()?);
        pos = label_end;
    }
    if out.is_empty() {
        return None;
    }
    Some((
        crate::host::canonical_authority(&out, "https", 443)?.host,
        wire_end,
    ))
}

/// Whether `reply` can be the response to `query`. A query whose question
/// cannot be read is answered by any response with its transaction ID.
pub fn is_answer_to(query: &[u8], reply: &[u8]) -> bool {
    match Question::parse(query, false) {
        Some(question) => question.matches(reply),
        None => {
            query.len() >= 2
                && reply.len() >= HEADER
                && reply[..2] == query[..2]
                && u16::from_be_bytes([reply[2], reply[3]]) & QR != 0
        }
    }
}

/// A header-only error for a query whose question cannot be read: NOTIMP
/// for another opcode, FORMERR otherwise. Nothing for a response or a
/// message too short to carry an ID.
pub fn refusal(request: &[u8]) -> Option<Vec<u8>> {
    const FORMERR: u16 = 1;
    const NOTIMP: u16 = 4;
    let header = request.get(..HEADER)?;
    let flags = u16::from_be_bytes([header[2], header[3]]);
    if flags & QR != 0 {
        return None;
    }
    let code = if flags & OPCODE == 0 { FORMERR } else { NOTIMP };
    let flags = QR | (flags & (OPCODE | RECURSION_DESIRED)) | RECURSION_AVAILABLE | code;
    let mut result = header[..2].to_vec();
    result.extend_from_slice(&flags.to_be_bytes());
    result.extend_from_slice(&[0; 8]);
    Some(result)
}

/// One message of a DNS stream: its length in two bytes, then the
/// message. The length itself bounds it to 65535 bytes.
pub async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let length = usize::from(stream.read_u16().await?);
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> io::Result<()> {
    let len = u16::try_from(bytes.len()).map_err(|_| io::ErrorKind::InvalidData)?;
    let mut framed = Vec::with_capacity(2 + bytes.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(bytes);
    stream.write_all(&framed).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const TTL: u32 = 30;

    fn query(kind: u16) -> Vec<u8> {
        let mut bytes = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x03AdS\x07example\0".to_vec();
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&[0, 1]);
        bytes
    }

    #[test]
    fn a_blocked_address_is_sinkholed_and_other_records_are_empty() {
        for (kind, length) in [(1, 4), (28, 16), (64, 0), (65, 0), (16, 0)] {
            let request = query(kind);
            let question = Question::parse(&request, false).unwrap();
            assert_eq!(question.host().as_deref(), Some("ads.example"));
            let answer = question.local_answer(TTL, false);
            assert!(question.matches(&answer));
            assert_eq!(answer[3] & 0xf, 0);
            assert_eq!(answer[7], u8::from(length > 0));
            if length > 0 {
                assert_eq!(&answer[answer.len() - length..], vec![0; length]);
                assert_eq!(
                    &answer[request.len() + 6..request.len() + 10],
                    &TTL.to_be_bytes()
                );
            } else {
                assert_eq!(answer.len(), request.len());
            }
        }
    }

    #[test]
    fn an_answer_with_no_lifetime_says_zero_seconds() {
        for kind in [1, 28] {
            let request = query(kind);
            let question = Question::parse(&request, false).unwrap();
            let answer = question.local_answer(0, false);
            assert_eq!(&answer[request.len() + 6..request.len() + 10], &[0; 4]);
            assert!(question.matches(&answer));
        }
    }

    #[test]
    fn only_a_bounded_question_and_its_matching_answer_are_accepted() {
        let request = query(65);
        let question = Question::parse(&request, false).unwrap();
        assert!(Question::parse(&request[..request.len() - 1], false).is_none());
        for (at, value) in [(5, 2), (12, 0xc0), (13, b'!')] {
            let mut bad = request.clone();
            bad[at] = value;
            assert!(Question::parse(&bad, false).is_none());
        }
        let mut answer = question.local_answer(TTL, false);
        answer[13] = b'a';
        assert!(question.matches(&answer));
        for index in [1, 14, request.len() - 3, request.len() - 1] {
            let mut other = answer.clone();
            other[index] ^= 1;
            assert!(!question.matches(&other));
        }
        let truncated = question.local_answer(TTL, true);
        assert!(question.matches(&truncated));
        assert_ne!(truncated[2] & 2, 0);
    }

    #[test]
    fn a_reply_must_answer_the_query_and_one_that_cannot_be_read_by_its_id() {
        let request = query(1);
        let answer = Question::parse(&request, false)
            .unwrap()
            .local_answer(0, false);
        assert!(is_answer_to(&request, &answer));
        let mut other_name = answer.clone();
        other_name[14] ^= 1;
        assert!(!is_answer_to(&request, &other_name));
        assert!(!is_answer_to(&request, &request));

        // Two questions: not read, so judged by the transaction alone.
        let mut two = request.clone();
        two[5] = 2;
        let mut reply = two.clone();
        reply[2] |= 0x80;
        assert!(is_answer_to(&two, &reply));
        assert!(!is_answer_to(&two, &two));
        reply[1] ^= 1;
        assert!(!is_answer_to(&two, &reply));
        assert!(!is_answer_to(&two, &reply[..HEADER - 1]));
        assert!(!is_answer_to(&[0x12], &answer));
    }

    #[test]
    fn a_query_that_cannot_be_read_is_refused_by_its_opcode() {
        let mut two = query(1);
        two[5] = 2;
        let refused = refusal(&two).unwrap();
        assert_eq!(refused.len(), HEADER);
        assert_eq!(&refused[..2], &two[..2]);
        assert_eq!(refused[2] & 0x80, 0x80);
        assert_eq!(refused[3] & 0xf, 1);
        let mut notify = query(1);
        notify[2] |= 0x20;
        assert_eq!(refusal(&notify).unwrap()[3] & 0xf, 4);
        assert!(refusal(&two[..HEADER - 1]).is_none());
        let mut response = query(1);
        response[2] |= 0x80;
        assert!(refusal(&response).is_none());
    }

    #[tokio::test]
    async fn stream_messages_carry_their_length_and_several_share_a_connection() {
        let (mut client, mut server) = tokio::io::duplex(1 << 17);
        let large = vec![7; usize::from(u16::MAX)];
        write_frame(&mut client, &query(1)).await.unwrap();
        write_frame(&mut client, &large).await.unwrap();
        write_frame(&mut client, &[]).await.unwrap();
        assert_eq!(read_frame(&mut server).await.unwrap(), query(1));
        assert_eq!(read_frame(&mut server).await.unwrap(), large);
        assert!(read_frame(&mut server).await.unwrap().is_empty());
        let too_long = vec![0; usize::from(u16::MAX) + 1];
        assert_eq!(
            write_frame(&mut client, &too_long)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        drop(client);
        assert!(read_frame(&mut server).await.is_err());
    }

    #[test]
    fn block_response_modes_emit_nxdomain_and_refused() {
        let req = query(A);
        let q = Question::parse(&req, false).unwrap();
        let nx = q.local_answer_with(0, false, BlockResponse::Nxdomain);
        assert!(q.matches(&nx));
        assert_eq!(nx[3] & 0x0f, 3);
        assert_eq!(nx[7], 0);
        let rf = q.local_answer_with(0, false, BlockResponse::Refused);
        assert!(q.matches(&rf));
        assert_eq!(rf[3] & 0x0f, 5);
        assert_eq!(rf[7], 0);
    }

    #[test]
    fn cname_targets_decodes_compressed_chains_and_stops_on_pointer_loops() {
        // Question: metrics.site.example (A)
        // Answer 1: CNAME -> tracker.ads.example
        let mut msg = b"\xab\xcd\x81\x80\0\x01\0\x01\0\0\0\0".to_vec();
        msg.extend_from_slice(b"\x07metrics\x04site\x07example\0");
        let example_offset = (HEADER + 13) as u8; // points to \x07example\0
        msg.extend_from_slice(&[0, 1, 0, 1]);
        // Answer RR: pointer to question name, type CNAME(5), class IN(1), ttl 60
        msg.extend_from_slice(&[0xc0, HEADER as u8, 0, 5, 0, 1, 0, 0, 0, 60]);
        // RDATA: \x07tracker\x03ads + pointer to example\0
        let rdata = [
            7,
            b't',
            b'r',
            b'a',
            b'c',
            b'k',
            b'e',
            b'r',
            3,
            b'a',
            b'd',
            b's',
            0xc0,
            example_offset,
        ];
        msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        msg.extend_from_slice(&rdata);
        assert_eq!(
            cname_targets(&msg, "metrics.site.example"),
            vec!["tracker.ads.example"]
        );
        // Unrelated owner name is not followed.
        assert!(cname_targets(&msg, "other.site.example").is_empty());

        // Zeroing TTLs clears Answer RR TTL while keeping packet valid.
        zero_ttls(&mut msg);
        let ttl_offset = HEADER + 22 + 4 + 2 + 4;
        assert_eq!(&msg[ttl_offset..ttl_offset + 4], &[0; 4]);

        // Self-referencing pointer loop must terminate cleanly with empty result.
        let mut looped = b"\xab\xcd\x81\x80\0\x01\0\x01\0\0\0\0\x01a\0\0\x01\0\x01".to_vec();
        let rdata_off = looped.len() + 12;
        looped.extend_from_slice(&[0xc0, HEADER as u8, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2]);
        looped.extend_from_slice(&[0xc0, rdata_off as u8]);
        assert!(cname_targets(&looped, "a").is_empty());
    }
}
