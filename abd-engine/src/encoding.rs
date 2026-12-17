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

//! Fail-open HTTP response decompression for body rewriting and cosmetic
//! filtering. Responses are decoded within bounded memory, concurrency and
//! time budgets before headers are modified; anything over budget passes
//! through with its original encoding and integrity headers intact.

use std::collections::{HashSet, VecDeque};
use std::io::{self, Write as _};
use std::pin::Pin;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};

use brotli_decompressor::DecompressorWriter;
use bytes::Bytes;
use flate2::write::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::Response;
use hyper::body::{Body, Frame, SizeHint};
use hyper::header::{
    ACCEPT_ENCODING, ACCEPT_RANGES, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, ETAG,
    HeaderMap, HeaderValue,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::limits::{MAX_CONTENT_ENCODINGS, MAX_DECODERS, REWRITE_WAIT};

/// Compressed bytes fed per decode step before yielding back to the runtime.
const INPUT_STEP: usize = 4 << 10;
/// Decode steps allowed before yielding to other tasks on the executor.
const STEPS_PER_YIELD: usize = 8;
/// Internal scratch buffer for brotli decompression.
const BROTLI_BUFFER: usize = 4 << 10;

static DECODERS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_DECODERS)));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Coding {
    Gzip,
    Deflate,
    Brotli,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ContentEncoding {
    Identity,
    /// Codings in decode order (outermost Content-Encoding first).
    Supported(Vec<Coding>),
    Unsupported,
}

/// Parse all `Content-Encoding` headers into decode order (outermost first).
pub(crate) fn parse_content_encoding(headers: &HeaderMap) -> ContentEncoding {
    let mut codings = Vec::new();
    for value in headers.get_all(CONTENT_ENCODING) {
        let Ok(text) = value.to_str() else {
            return ContentEncoding::Unsupported;
        };
        for raw in text.split(',') {
            let token = raw.trim_ascii();
            if token.is_empty() || token.eq_ignore_ascii_case("identity") {
                continue;
            }
            let coding =
                if token.eq_ignore_ascii_case("gzip") || token.eq_ignore_ascii_case("x-gzip") {
                    Coding::Gzip
                } else if token.eq_ignore_ascii_case("deflate") {
                    Coding::Deflate
                } else if token.eq_ignore_ascii_case("br") {
                    Coding::Brotli
                } else {
                    return ContentEncoding::Unsupported;
                };
            codings.push(coding);
            if codings.len() > MAX_CONTENT_ENCODINGS {
                return ContentEncoding::Unsupported;
            }
        }
    }
    if codings.is_empty() {
        ContentEncoding::Identity
    } else {
        codings.reverse();
        ContentEncoding::Supported(codings)
    }
}

/// Whether `Cache-Control` includes the `no-transform` directive.
pub(crate) fn has_no_transform(headers: &HeaderMap) -> bool {
    headers.get_all(CACHE_CONTROL).iter().any(|value| {
        value.to_str().is_ok_and(|text| {
            text.split(',').any(|directive| {
                directive
                    .split('=')
                    .next()
                    .is_some_and(|name| name.trim_ascii().eq_ignore_ascii_case("no-transform"))
            })
        })
    })
}

/// Whether the client explicitly forbids `identity` (unencoded) responses.
pub(crate) fn forbids_identity(headers: &HeaderMap) -> bool {
    let mut explicit: Option<bool> = None;
    let mut wildcard_zero = false;
    for value in headers.get_all(ACCEPT_ENCODING) {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for part in text.split(',') {
            let trimmed = part.trim_ascii();
            if trimmed.is_empty() {
                continue;
            }
            let (name, params) = split_coding(trimmed);
            if name.eq_ignore_ascii_case("identity") {
                explicit = Some(is_zero_q(params));
            } else if name == "*" && is_zero_q(params) {
                wildcard_zero = true;
            }
        }
    }
    explicit.unwrap_or(wildcard_zero)
}

/// Remove unsupported encodings (such as `zstd`) from `Accept-Encoding` while
/// keeping every supported encoding the client advertised and preserving
/// explicit exclusions when expanding `*`.
pub(crate) fn cap_accept_encoding(headers: &mut HeaderMap) {
    if !headers.contains_key(ACCEPT_ENCODING) || forbids_identity(headers) {
        return;
    }
    let named = explicit_codings(headers);
    let mut kept: Vec<String> = Vec::new();
    let mut has_positive = false;
    for value in headers.get_all(ACCEPT_ENCODING) {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for part in text.split(',') {
            let trimmed = part.trim_ascii();
            if trimmed.is_empty() {
                continue;
            }
            let (name, params) = split_coding(trimmed);
            let zero_q = is_zero_q(params);
            if is_supported_token(name) {
                kept.push(trimmed.to_owned());
                has_positive |= !zero_q;
            } else if name == "*" {
                if zero_q {
                    kept.push(trimmed.to_owned());
                } else if let Some(expanded) = expand_wildcard(params, &named) {
                    kept.push(expanded);
                    has_positive = true;
                }
            }
        }
    }
    headers.remove(ACCEPT_ENCODING);
    let value = if has_positive {
        HeaderValue::from_str(&kept.join(", "))
            .unwrap_or_else(|_| HeaderValue::from_static("identity"))
    } else {
        HeaderValue::from_static("identity")
    };
    headers.insert(ACCEPT_ENCODING, value);
}

fn explicit_codings(headers: &HeaderMap) -> HashSet<String> {
    let mut names = HashSet::new();
    for value in headers.get_all(ACCEPT_ENCODING) {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for part in text.split(',') {
            let (name, _) = split_coding(part.trim_ascii());
            if !name.is_empty() && name != "*" {
                let lower = name.to_ascii_lowercase();
                if lower == "x-gzip" {
                    names.insert("gzip".to_owned());
                }
                names.insert(lower);
            }
        }
    }
    names
}

fn split_coding(part: &str) -> (&str, &str) {
    part.split_once(';')
        .map_or((part, ""), |(n, p)| (n.trim_ascii(), p.trim_ascii()))
}

fn is_supported_token(name: &str) -> bool {
    name.eq_ignore_ascii_case("gzip")
        || name.eq_ignore_ascii_case("x-gzip")
        || name.eq_ignore_ascii_case("deflate")
        || name.eq_ignore_ascii_case("br")
        || name.eq_ignore_ascii_case("identity")
}

pub(crate) fn is_zero_q(params: &str) -> bool {
    params.split(';').any(|param| {
        let Some((k, v)) = param.trim_ascii().split_once('=') else {
            return false;
        };
        k.trim_ascii().eq_ignore_ascii_case("q")
            && v.trim_ascii().parse::<f32>().is_ok_and(|q| q <= 0.0)
    })
}

fn expand_wildcard(params: &str, named: &HashSet<String>) -> Option<String> {
    let mut entries = Vec::new();
    for coding in ["gzip", "deflate", "br"] {
        if named.contains(coding) {
            continue;
        }
        if params.is_empty() {
            entries.push(coding.to_owned());
        } else {
            entries.push(format!("{coding};{params}"));
        }
    }
    (!entries.is_empty()).then(|| entries.join(", "))
}

/// Attempt to decode an encoded response within bounded memory, time and
/// concurrency limits. On any failure or budget exhaustion, returns the
/// original response headers and compressed stream untouched (fail open).
/// The decoder permit stays held by the returned body until its buffered
/// bytes are consumed or dropped.
#[cfg(test)]
pub(crate) async fn decompress<B>(
    response: Response<B>,
    codings: Vec<Coding>,
) -> Response<BoxBody<Bytes, B::Error>>
where
    B: Body<Data = Bytes> + Send + Sync + Unpin + 'static,
    B::Error: Send + Sync + Unpin + 'static,
{
    decompress_limited(response, codings, crate::limits::MAX_REWRITE_BODY).await
}

pub(crate) async fn decompress_limited<B>(
    response: Response<B>,
    codings: Vec<Coding>,
    limit: usize,
) -> Response<BoxBody<Bytes, B::Error>>
where
    B: Body<Data = Bytes> + Send + Sync + Unpin + 'static,
    B::Error: Send + Sync + Unpin + 'static,
{
    decompress_with(response, codings, &DECODERS, limit).await
}

async fn decompress_with<B>(
    response: Response<B>,
    codings: Vec<Coding>,
    decoders: &Arc<Semaphore>,
    limit: usize,
) -> Response<BoxBody<Bytes, B::Error>>
where
    B: Body<Data = Bytes> + Send + Sync + Unpin + 'static,
    B::Error: Send + Sync + Unpin + 'static,
{
    let Ok(permit) = decoders.clone().try_acquire_owned() else {
        return response.map(BodyExt::boxed);
    };
    let (mut parts, mut body) = response.into_parts();
    let deadline = Instant::now() + REWRITE_WAIT;
    let mut raw_frames: VecDeque<Frame<Bytes>> = VecDeque::new();
    let mut raw_bytes = 0usize;
    let mut trailers: Option<HeaderMap> = None;
    let mut pipeline = Pipeline::new(codings, limit);

    let outcome = collect_and_decode(
        &mut body,
        &mut pipeline,
        &mut raw_frames,
        &mut raw_bytes,
        &mut trailers,
        deadline,
        limit,
    )
    .await;

    match outcome {
        DecodeOutcome::Decoded(decoded) => {
            strip_representation_headers(&mut parts.headers);
            let body = decoded_body(decoded, trailers, permit);
            Response::from_parts(parts, body)
        }
        DecodeOutcome::Fallback(terminal_error) => {
            // Fail open: keep original encoding, length, ETag and digests intact,
            // and replay any upstream error after buffered prefix frames.
            let hold = (!raw_frames.is_empty()).then_some(permit);
            Response::from_parts(
                parts,
                PrefixBody::new(raw_frames, terminal_error, body, hold).boxed(),
            )
        }
    }
}

enum DecodeOutcome<E> {
    Decoded(Vec<u8>),
    Fallback(Option<E>),
}

async fn collect_and_decode<B: Body<Data = Bytes> + Unpin>(
    body: &mut B,
    pipeline: &mut Pipeline,
    raw_frames: &mut VecDeque<Frame<Bytes>>,
    raw_bytes: &mut usize,
    trailers: &mut Option<HeaderMap>,
    deadline: Instant,
    limit: usize,
) -> DecodeOutcome<B::Error> {
    let mut out = Vec::new();
    let mut steps = 0usize;
    loop {
        let Ok(next) = tokio::time::timeout_at(deadline, body.frame()).await else {
            return DecodeOutcome::Fallback(None);
        };
        match next {
            None => {
                let Ok(tail) = pipeline.finish() else {
                    return DecodeOutcome::Fallback(None);
                };
                if out
                    .len()
                    .checked_add(tail.len())
                    .is_none_or(|total| total > limit)
                {
                    return DecodeOutcome::Fallback(None);
                }
                out.extend_from_slice(&tail);
                return DecodeOutcome::Decoded(out);
            }
            Some(Err(err)) => return DecodeOutcome::Fallback(Some(err)),
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    let Some(next_raw) = raw_bytes.checked_add(data.len()) else {
                        raw_frames.push_back(frame);
                        return DecodeOutcome::Fallback(None);
                    };
                    let chunk = data.clone();
                    raw_frames.push_back(frame);
                    if next_raw > limit {
                        return DecodeOutcome::Fallback(None);
                    }
                    *raw_bytes = next_raw;
                    if !decode_chunk(pipeline, &chunk, &mut out, &mut steps, limit).await {
                        return DecodeOutcome::Fallback(None);
                    }
                } else {
                    if let Some(map) = frame.trailers_ref() {
                        let mut cleaned = map.clone();
                        strip_digest_headers(&mut cleaned);
                        *trailers = Some(cleaned);
                    }
                    raw_frames.push_back(frame);
                }
            }
        }
    }
}

async fn decode_chunk(
    pipeline: &mut Pipeline,
    chunk: &[u8],
    out: &mut Vec<u8>,
    steps: &mut usize,
    limit: usize,
) -> bool {
    for slice in chunk.chunks(INPUT_STEP) {
        let Ok(decoded) = pipeline.push(slice) else {
            return false;
        };
        if out.len().saturating_add(decoded.len()) > limit {
            return false;
        }
        out.extend_from_slice(&decoded);
        *steps += 1;
        if (*steps).is_multiple_of(STEPS_PER_YIELD) {
            tokio::task::yield_now().await;
        }
    }
    true
}

fn strip_representation_headers(headers: &mut HeaderMap) {
    for name in [CONTENT_ENCODING, CONTENT_LENGTH, ACCEPT_RANGES, ETAG] {
        headers.remove(name);
    }
    strip_digest_headers(headers);
}

fn strip_digest_headers(headers: &mut HeaderMap) {
    for name in ["content-md5", "digest", "content-digest", "repr-digest"] {
        headers.remove(name);
    }
}

fn decoded_body<E>(
    decoded: Vec<u8>,
    trailers: Option<HeaderMap>,
    permit: OwnedSemaphorePermit,
) -> BoxBody<Bytes, E>
where
    E: Send + Sync + 'static,
{
    let mut frames = VecDeque::new();
    if !decoded.is_empty() {
        frames.push_back(Frame::data(Bytes::from(decoded)));
    }
    if let Some(map) = trailers
        && !map.is_empty()
    {
        frames.push_back(Frame::trailers(map));
    }
    if frames.is_empty() {
        drop(permit);
        return Full::new(Bytes::new()).map_err(|e| match e {}).boxed();
    }
    QueuedBody::new(frames, permit).boxed()
}

struct QueuedBody<E> {
    frames: VecDeque<Frame<Bytes>>,
    permit: Option<OwnedSemaphorePermit>,
    _marker: std::marker::PhantomData<fn() -> E>,
}

impl<E> QueuedBody<E> {
    fn new(frames: VecDeque<Frame<Bytes>>, permit: OwnedSemaphorePermit) -> Self {
        Self {
            frames,
            permit: Some(permit),
            _marker: std::marker::PhantomData,
        }
    }
}

impl<E> Body for QueuedBody<E> {
    type Data = Bytes;
    type Error = E;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, E>>> {
        let this = self.get_mut();
        let next = this.frames.pop_front().map(Ok);
        if this.frames.is_empty() {
            this.permit = None;
        }
        Poll::Ready(next)
    }
}

pub(crate) struct PrefixBody<B: Body> {
    prefix: VecDeque<Frame<Bytes>>,
    terminal_error: Option<B::Error>,
    inner: B,
    permit: Option<OwnedSemaphorePermit>,
}

impl<B: Body> PrefixBody<B> {
    pub(crate) fn new(
        prefix: VecDeque<Frame<Bytes>>,
        terminal_error: Option<B::Error>,
        inner: B,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        Self {
            prefix,
            terminal_error,
            inner,
            permit,
        }
    }
}

impl<B: Body<Data = Bytes> + Unpin> Body for PrefixBody<B>
where
    B::Error: Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let this = self.get_mut();
        if let Some(frame) = this.prefix.pop_front() {
            if this.prefix.is_empty() {
                this.permit = None;
            }
            return Poll::Ready(Some(Ok(frame)));
        }
        this.permit = None;
        if let Some(err) = this.terminal_error.take() {
            return Poll::Ready(Some(Err(err)));
        }
        Pin::new(&mut this.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_empty() && self.terminal_error.is_none() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = self.inner.size_hint();
        let buffered: u64 = self
            .prefix
            .iter()
            .filter_map(Frame::data_ref)
            .map(|bytes| bytes.len() as u64)
            .sum();
        if let Some(upper) = hint.upper() {
            hint.set_upper(upper.saturating_add(buffered));
        }
        hint.set_lower(hint.lower().saturating_add(buffered));
        hint
    }
}

struct Pipeline {
    decoders: Vec<Decoder>,
    limit: usize,
}

impl Pipeline {
    fn new(codings: Vec<Coding>, limit: usize) -> Self {
        let decoders = codings
            .into_iter()
            .map(|c| Decoder::new(c, limit))
            .collect();
        Self { decoders, limit }
    }

    fn push(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        let mut stage = data.to_vec();
        for decoder in &mut self.decoders {
            if stage.is_empty() {
                break;
            }
            stage = decoder.push(&stage, self.limit)?;
        }
        Ok(stage)
    }

    fn finish(&mut self) -> io::Result<Vec<u8>> {
        let decoders = std::mem::take(&mut self.decoders);
        let mut stage = Vec::new();
        for mut decoder in decoders {
            let mut next = if stage.is_empty() {
                Vec::new()
            } else {
                decoder.push(&stage, self.limit)?
            };
            next.extend_from_slice(&decoder.finish(self.limit)?);
            stage = next;
        }
        Ok(stage)
    }
}

struct OutputBuf {
    bytes: Vec<u8>,
    total: usize,
    limit: usize,
}

impl OutputBuf {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            total: 0,
            limit,
        }
    }

    fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.bytes)
    }
}

impl io::Write for OutputBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self
            .total
            .checked_add(buf.len())
            .filter(|&total| total <= self.limit)
            .ok_or_else(|| io::Error::other("decompressed response exceeds size limit"))?;
        self.total = next;
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum Decoder {
    Gzip(MultiGzDecoder<OutputBuf>),
    Deflate(DeflateState),
    Brotli(Box<DecompressorWriter<OutputBuf>>),
}

enum DeflateState {
    Probing(Vec<u8>),
    Zlib(ZlibDecoder<OutputBuf>),
    Raw(DeflateDecoder<OutputBuf>),
}

impl Decoder {
    fn new(coding: Coding, limit: usize) -> Self {
        match coding {
            Coding::Gzip => Self::Gzip(MultiGzDecoder::new(OutputBuf::new(limit))),
            Coding::Deflate => Self::Deflate(DeflateState::Probing(Vec::with_capacity(2))),
            Coding::Brotli => Self::Brotli(Box::new(DecompressorWriter::new(
                OutputBuf::new(limit),
                BROTLI_BUFFER,
            ))),
        }
    }

    fn push(&mut self, data: &[u8], limit: usize) -> io::Result<Vec<u8>> {
        match self {
            Self::Gzip(decoder) => {
                decoder.write_all(data)?;
                decoder.flush()?;
                Ok(decoder.get_mut().take())
            }
            Self::Deflate(state) => state.push(data, limit),
            Self::Brotli(decoder) => {
                decoder.write_all(data)?;
                decoder.flush()?;
                Ok(decoder.get_mut().take())
            }
        }
    }

    fn finish(self, limit: usize) -> io::Result<Vec<u8>> {
        match self {
            Self::Gzip(decoder) => Ok(decoder.finish()?.take()),
            Self::Deflate(state) => state.finish(limit),
            Self::Brotli(decoder) => {
                let mut out = decoder
                    .into_inner()
                    .map_err(|_| io::Error::other("truncated brotli response"))?;
                Ok(out.take())
            }
        }
    }
}

impl DeflateState {
    fn push(&mut self, data: &[u8], limit: usize) -> io::Result<Vec<u8>> {
        if data.is_empty() {
            return Ok(Vec::new());
        }
        if let Self::Probing(buf) = self {
            buf.extend_from_slice(data);
            if buf.len() < 2 {
                return Ok(Vec::new());
            }
            let buffered = std::mem::take(buf);
            *self = if looks_like_zlib(buffered[0], buffered[1]) {
                Self::Zlib(ZlibDecoder::new(OutputBuf::new(limit)))
            } else {
                Self::Raw(DeflateDecoder::new(OutputBuf::new(limit)))
            };
            return self.push(&buffered, limit);
        }
        match self {
            Self::Zlib(decoder) => {
                decoder.write_all(data)?;
                decoder.flush()?;
                Ok(decoder.get_mut().take())
            }
            Self::Raw(decoder) => {
                decoder.write_all(data)?;
                decoder.flush()?;
                Ok(decoder.get_mut().take())
            }
            Self::Probing(_) => unreachable!(),
        }
    }

    fn finish(self, limit: usize) -> io::Result<Vec<u8>> {
        match self {
            Self::Probing(buf) if buf.is_empty() => Ok(Vec::new()),
            Self::Probing(buf) => {
                let mut decoder = DeflateDecoder::new(OutputBuf::new(limit));
                decoder.write_all(&buf)?;
                Ok(decoder.finish()?.take())
            }
            Self::Zlib(decoder) => Ok(decoder.finish()?.take()),
            Self::Raw(decoder) => Ok(decoder.finish()?.take()),
        }
    }
}

fn looks_like_zlib(b0: u8, b1: u8) -> bool {
    let cm = b0 & 0x0f;
    let cinfo = b0 >> 4;
    let check = (u16::from(b0) << 8) | u16::from(b1);
    cm == 8 && cinfo <= 7 && check.is_multiple_of(31)
}

#[cfg(test)]
mod tests;
