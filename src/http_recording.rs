//! The original content-coding of a response, captured on the wire
//! before ureq's transparent decoding strips it.
//!
//! ureq decodes a gzip- or brotli-coded response and strips its
//! `Content-Encoding` and `Content-Length` headers before the caller
//! sees it, so a coded chunked response arrives with no encoding
//! field at all — exactly like an ordinary unencoded one. The
//! capped read cannot prove identity from the headers it sees, so
//! the coding is captured here, at the transport, where the
//! response head still carries it, and handed to the guard
//! (`read_ranged_body` in `http.rs`).
//!
//! The capture is a wrapping connector (`RecordingConnector`)
//! around the client's connector chain. It wraps each transport
//! in a `RecordingTransport` that pumps bytes between ureq's
//! buffers and the inner transport's buffers and feeds the response
//! head to a `ResponseHeadRecorder`. The recorder parses the head
//! (status line plus headers) as it arrives, skips leading blank
//! lines (as the pinned HTTP parser does) and interim `1xx` heads,
//! and publishes the final head's `Content-Encoding`
//! declaration into a shared slot. The pump never modifies,
//! reorders, or drops a byte: it only copies — the recorded bytes
//! are the bytes ureq parses.
//!
//! The slot is written once per response head and read once per
//! capped read: the recording agent is built fresh for each capped
//! read and never pools a connection (`max_idle_connections(0)`),
//! so each transport sees exactly one response. The slot is reset
//! whenever a transport is created, so a recording belongs to the
//! response its transport carries and no other: an earlier retry
//! attempt's coding is wiped when the next attempt connects — a
//! response whose head never records leaves the slot empty rather
//! than inheriting another response's coding. A CONNECT proxy's
//! `200` never reaches the recorder at all: the inner connector
//! consumes it during the CONNECT handshake, before the recording
//! transport wraps the tunnel, so the slot can only ever hold the
//! origin head's coding. A missing recording
//! — the head never completed, the head was malformed, or the read
//! did not go through a recording agent — means the guard falls
//! back to the headers it sees, which refuse a chunked response
//! with no identity declaration. The failure direction is always
//! refusal.

use std::sync::{Arc, Mutex};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, Transport,
};

/// The `Content-Encoding` declaration the origin sent on a
/// response, as observed on the wire. An empty declaration — the
/// origin sent no `Content-Encoding` field — is itself the
/// identity case: an ordinary unencoded response carries no
/// coding. A value that cannot be read as identity is not
/// identity: garbage in the field refuses, never accepts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OriginalCoding {
    /// Every `Content-Encoding` field value the origin sent, in
    /// order. Empty when the origin sent none.
    values: Vec<String>,
}

/// Lock a recording slot, recovering the guard when an
/// earlier holder panicked: the slot carries one coding
/// value, written and read whole, so a poisoned lock still
/// holds a usable recording and must not panic the guard
/// that reads it.
pub(crate) fn lock_coding_slot(
    slot: &Mutex<Option<OriginalCoding>>,
) -> std::sync::MutexGuard<'_, Option<OriginalCoding>> {
    slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl OriginalCoding {
    /// Whether the recorded declaration proves the body arrived as
    /// identity: no coding declared, or every declared coding
    /// says identity. Any other coding — or a value that cannot be
    /// read as identity — means the body is not the identity
    /// representation.
    pub fn is_identity(&self) -> bool {
        self.values
            .iter()
            .all(|value| value.trim().eq_ignore_ascii_case("identity"))
    }

    /// Whether the recorded declaration is identity, or a
    /// single `gzip`/`x-gzip` coding (case-insensitive) —
    /// the one coding ureq decodes transparently to the
    /// file bytes. A second field beside a leading gzip,
    /// or a list naming gzip beside anything else, is not
    /// the single coding: ureq decodes one layer and
    /// strips every field, so only this recording can
    /// refuse the rest.
    pub fn is_identity_or_single_gzip(&self) -> bool {
        self.is_identity()
            || (self.values.len() == 1
                && (self.values[0].trim().eq_ignore_ascii_case("gzip")
                    || self.values[0].trim().eq_ignore_ascii_case("x-gzip")))
    }
}

/// The largest response head the recorder accumulates: ureq refuses
/// heads over its own 64 KiB limit first, so a head this size is
/// already pathological — and the accumulator is bounded either way.
const MAX_HEAD_BYTES: usize = 128 * 1024;

/// One HTTP response head, parsed from the bytes as they arrive on
/// the wire. Feeds on the input byte stream; completes when the head
/// terminator arrives. Interim `1xx` heads are skipped (they carry
/// no body, so the final head follows at once); a malformed head,
/// or one that never terminates within the cap, completes with no
/// coding — the guard then falls back to the headers it sees.
struct ResponseHeadRecorder {
    buf: Vec<u8>,
    /// Set once a final head was parsed (or parsing failed): the
    /// recorder stops accumulating after this.
    done: bool,
}

impl std::fmt::Debug for ResponseHeadRecorder {
    /// The buffer is a raw response head: it can carry
    /// `Set-Cookie`, so debug output names its length only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseHeadRecorder")
            .field("buf_len", &self.buf.len())
            .field("done", &self.done)
            .finish()
    }
}

impl ResponseHeadRecorder {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            done: false,
        }
    }

    /// Feed newly arrived bytes. Returns the recorded coding the
    /// first time a final head completes, and `None` after that —
    /// including when the head was malformed or never completed.
    fn feed(&mut self, bytes: &[u8]) -> Option<OriginalCoding> {
        if self.done {
            return None;
        }
        // Accumulate only up to the cap: beyond it the head is
        // malformed for this reader, and the accumulator stays
        // bounded.
        let room = MAX_HEAD_BYTES.saturating_sub(self.buf.len());
        self.buf.extend_from_slice(&bytes[..bytes.len().min(room)]);
        loop {
            let Some(end) = find_head_end(&self.buf) else {
                if self.buf.len() >= MAX_HEAD_BYTES {
                    // No terminator within the cap: the head never
                    // completes, so there is no coding to record.
                    self.done = true;
                }
                return None;
            };
            match parse_head(&self.buf[..end]) {
                Head::Interim => {
                    // A 1xx head carries no body: the final head
                    // follows at once, so drop the interim head
                    // and keep scanning the bytes that follow it —
                    // an interim head and the final head can
                    // arrive in one chunk.
                    self.buf.drain(..end);
                }
                Head::Final(coding) => {
                    self.done = true;
                    self.buf.clear();
                    return Some(coding);
                }
                Head::Malformed => {
                    self.done = true;
                    self.buf.clear();
                    return None;
                }
            }
        }
    }
}

/// The parse outcome for one response head.
enum Head {
    /// A `1xx` interim head: no body follows, the final head is next.
    Interim,
    /// The final head, with its `Content-Encoding` declaration.
    Final(OriginalCoding),
    /// The head could not be parsed: the status line was malformed,
    /// or a continuation line had no header to continue.
    Malformed,
}

/// The end of the first complete response head in `buf` — just
/// past its terminating empty line — or `None` when no complete
/// head is present yet. A line ends at `\n`, with an optional
/// `\r` before it; an empty line ends the head. Leading empty
/// lines are skipped, as httparse skips blank lines before the
/// status line (`skip_empty_lines` in the pinned httparse
/// 1.10.1): a head that starts with blank lines is recorded,
/// not refused for the blanks alone. Only truly empty lines are
/// skipped — a line of spaces is not empty, and httparse rejects
/// it as part of the status line. This matches the lenient line
/// endings httparse accepts, so a server that ends its lines with
/// bare `\n` is recorded rather than refused for its line
/// endings alone.
fn find_head_end(buf: &[u8]) -> Option<usize> {
    let mut start = 0;
    // Whether a non-empty line (the status line) has been seen:
    // an empty line ends the head only after it.
    let mut seen_status = false;
    loop {
        let nl = buf[start..].iter().position(|&b| b == b'\n')?;
        let line_end = start + nl;
        let line = &buf[start..line_end];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            if seen_status {
                return Some(line_end + 1);
            }
            // A leading empty line: skipped, as httparse skips
            // blank lines before the status line.
        } else {
            seen_status = true;
        }
        start = line_end + 1;
    }
}

/// Parse one response head (status line plus headers, without the
/// terminating empty line) into its `Content-Encoding` declaration.
/// The head is parsed byte-wise: a non-UTF-8 value is still a
/// value, and it is not identity.
fn parse_head(head: &[u8]) -> Head {
    let mut lines = head.split(|&b| b == b'\n');
    // Skip the leading empty lines the head end allows before the
    // status line, matching httparse: a head that starts with
    // blank lines still parses.
    let status = loop {
        let Some(line) = lines.next() else {
            return Head::Malformed;
        };
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if !line.is_empty() {
            break line;
        }
    };
    let Some(code) = parse_status_code(status) else {
        return Head::Malformed;
    };
    if (100..200).contains(&code) {
        return Head::Interim;
    }
    let mut values: Vec<String> = Vec::new();
    // The index of the most recent `Content-Encoding` value, for
    // continuation lines: a folded value that does not spell
    // identity refuses, so the fold appends to the stored value
    // as-is.
    let mut last_coding: Option<usize> = None;
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            let Some(i) = last_coding else {
                return Head::Malformed;
            };
            values[i].push_str(&String::from_utf8_lossy(line));
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            // A header line with no colon is malformed.
            return Head::Malformed;
        };
        let name = &line[..colon];
        let value = trim_header_value(&line[colon + 1..]);
        if name.eq_ignore_ascii_case(b"content-encoding") {
            values.push(String::from_utf8_lossy(value).into_owned());
            last_coding = Some(values.len() - 1);
        } else {
            last_coding = None;
        }
    }
    Head::Final(OriginalCoding { values })
}

/// The three-digit status code of a status line (`HTTP/1.1 200
/// OK`), or `None` when the line is not a status line.
fn parse_status_code(line: &[u8]) -> Option<u32> {
    let line = line.strip_prefix(b"HTTP/")?;
    let rest = line.split(|&b| b == b' ').nth(1)?;
    if rest.len() < 3 || !rest[..3].iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(&rest[..3]).ok()?.parse().ok()
}

/// Strip leading and trailing spaces and horizontal tabs from a
/// header value, as the field-value grammar allows.
fn trim_header_value(value: &[u8]) -> &[u8] {
    let mut value = value;
    while matches!(value.first(), Some(b' ' | b'\t')) {
        value = &value[1..];
    }
    while matches!(value.last(), Some(b' ' | b'\t')) {
        value = &value[..value.len() - 1];
    }
    value
}

/// A transport that records the origin's `Content-Encoding`
/// declaration from the response head as it passes through, and
/// publishes it into a shared slot. The pump copies bytes between
/// ureq's buffers and the inner transport's buffers without
/// modifying, reordering, or dropping any of them: the recorded
/// bytes are the bytes ureq parses. The recording is published the
/// moment the final head completes — before ureq returns the
/// response — so the guard reads it after the response arrives.
/// Creating the transport resets the shared slot, so the recording
/// it publishes belongs to the response this transport carries:
/// any earlier attempt's recording is wiped before this
/// transport's head is read.
#[derive(Debug)]
pub struct RecordingTransport {
    inner: Box<dyn Transport>,
    bufs: LazyBuffers,
    recorder: ResponseHeadRecorder,
    slot: Arc<Mutex<Option<OriginalCoding>>>,
}

impl RecordingTransport {
    fn new(
        inner: Box<dyn Transport>,
        slot: Arc<Mutex<Option<OriginalCoding>>>,
        input_size: usize,
        output_size: usize,
    ) -> Self {
        // A new transport starts a new recording context: the slot
        // must not carry another response's coding into this
        // response's guard read. A retry attempt's transport wipes
        // the previous attempt's coding before the new head is
        // recorded. (A CONNECT proxy's `200` needs no wiping: the
        // inner connector consumes it during the handshake,
        // before this transport wraps the tunnel, so it never
        // reaches the recorder.) A response whose head never
        // records then leaves the slot empty — the conservative
        // fallback — instead of inheriting a coding that belongs
        // to another response.
        *lock_coding_slot(&slot) = None;
        Self {
            inner,
            bufs: LazyBuffers::new(input_size, output_size),
            recorder: ResponseHeadRecorder::new(),
            slot,
        }
    }

    /// Pump every unconsumed inner byte into this transport's
    /// buffers — consuming it from the inner as it is copied, so
    /// no byte is ever copied twice — and feed the copy to the head
    /// recorder until the head completes. Returns whether any byte
    /// was pumped. When this transport's buffer fills, the rest
    /// stays in the inner input for the next call.
    fn pump_inner_input(&mut self) -> bool {
        let mut copied = false;
        loop {
            let tail_len = self.inner.buffers().input().len();
            if tail_len == 0 {
                break;
            }
            let space = self.bufs.input_append_buf().len();
            if space == 0 {
                break;
            }
            let n = tail_len.min(space);
            {
                let chunk: &[u8] = &self.inner.buffers().input()[..n];
                self.bufs.input_append_buf()[..n].copy_from_slice(chunk);
                if let Some(coding) = self.recorder.feed(chunk) {
                    *lock_coding_slot(&self.slot) = Some(coding);
                }
            }
            self.bufs.input_appended(n);
            self.inner.buffers().input_consume(n);
            copied = true;
        }
        copied
    }
}

impl Transport for RecordingTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.bufs
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        // The request ureq wrote into this transport's output
        // buffer goes to the inner transport in slices of its
        // output buffer: the inner buffer is never smaller than
        // the request in practice (both are the configured output
        // size), but the loop keeps a larger write correct.
        let mut sent = 0;
        while sent < amount {
            let space = self.inner.buffers().output().len();
            if space == 0 {
                return Err(ureq::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "recording transport: inner output buffer is empty",
                )));
            }
            let n = (amount - sent).min(space);
            self.inner.buffers().output()[..n].copy_from_slice(&self.bufs.output()[sent..sent + n]);
            self.inner.transmit_output(n, timeout)?;
            sent += n;
        }
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        // Drain pending input before waiting for more: a previous
        // call can leave bytes in the inner input when this
        // transport's buffer fills, and those bytes are consumable
        // now — attempting I/O first would block (or time out)
        // while bytes sit unread in the inner buffer.
        if self.pump_inner_input() {
            return Ok(true);
        }
        // Nothing pending (the inner input is empty, or this
        // transport's buffer is full): fill the inner transport
        // first, then pump what arrived.
        let progressed = self.inner.await_input(timeout)?;
        let copied = self.pump_inner_input();
        Ok(progressed || copied)
    }

    fn is_open(&mut self) -> bool {
        self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}

/// A connector that wraps the client's connector chain
/// (SOCKS, CONNECT proxy, TCP, TLS) and records the origin's
/// `Content-Encoding` declaration from each response head,
/// publishing it into `slot`. The inner chain is consulted at
/// connect time exactly as it would be unwrapped, so proxy and
/// TLS behaviour are unchanged — only the transport is wrapped.
#[derive(Debug)]
pub struct RecordingConnector<C> {
    inner: C,
    slot: Arc<Mutex<Option<OriginalCoding>>>,
    input_size: usize,
    output_size: usize,
}

impl<C> RecordingConnector<C> {
    /// Wrap `inner`; `slot` receives the recorded coding,
    /// `input_size`/`output_size` size the recording transport's
    /// buffers (the agent config's sizes).
    pub fn new(
        inner: C,
        slot: Arc<Mutex<Option<OriginalCoding>>>,
        input_size: usize,
        output_size: usize,
    ) -> Self {
        Self {
            inner,
            slot,
            input_size,
            output_size,
        }
    }
}

impl<C: Connector> Connector for RecordingConnector<C> {
    type Out = RecordingTransport;

    fn connect(
        &self,
        details: &ConnectionDetails,
        _chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(transport) = self.inner.connect(details, None)? else {
            return Ok(None);
        };
        Ok(Some(RecordingTransport::new(
            transport.boxed(),
            Arc::clone(&self.slot),
            self.input_size,
            self.output_size,
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn recorded(head: &[u8]) -> Option<OriginalCoding> {
        let mut recorder = ResponseHeadRecorder::new();
        recorder.feed(head)
    }

    #[test]
    fn absent_coding_is_identity() {
        let coding = recorded(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .expect("a complete head records");
        assert!(coding.is_identity());
    }

    #[test]
    fn identity_coding_is_identity() {
        let coding = recorded(b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\n\r\n")
            .expect("a complete head records");
        assert!(coding.is_identity());
    }

    #[test]
    fn gzip_coding_is_not_identity() {
        let coding = recorded(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n")
            .expect("a complete head records");
        assert!(!coding.is_identity());
    }

    #[test]
    fn coding_match_is_case_insensitive_and_trimmed() {
        let coding = recorded(b"HTTP/1.1 200 OK\r\nContent-Encoding:  Identity \r\n\r\n")
            .expect("a complete head records");
        assert!(coding.is_identity());
    }

    #[test]
    fn multi_coding_is_not_identity() {
        let coding = recorded(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip, identity\r\n\r\n")
            .expect("a complete head records");
        assert!(!coding.is_identity());
    }

    #[test]
    fn head_split_across_feeds_records() {
        let mut recorder = ResponseHeadRecorder::new();
        assert_eq!(recorder.feed(b"HTTP/1.1 200 OK\r\nContent-"), None);
        assert_eq!(recorder.feed(b"Encoding: gzip\r"), None);
        let coding = recorder.feed(b"\n\r\n").expect("the head completes");
        assert!(!coding.is_identity());
        // A completed recorder takes no further coding.
        assert_eq!(recorder.feed(b"HTTP/1.1 200 OK\r\n\r\n"), None);
    }

    #[test]
    fn interim_heads_are_skipped() {
        let mut recorder = ResponseHeadRecorder::new();
        assert_eq!(
            recorder.feed(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101 Switching Protocols\r\n\r\n"),
            None,
        );
        let coding = recorder
            .feed(b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\n\r\n")
            .expect("the final head records");
        assert!(coding.is_identity());
    }

    #[test]
    fn multiple_coding_fields_are_collected() {
        let coding = recorded(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\n\r\n",
        )
        .expect("a complete head records");
        assert!(!coding.is_identity());
    }

    #[test]
    fn folded_coding_value_is_not_identity() {
        let coding = recorded(b"HTTP/1.1 200 OK\r\nContent-Encoding: ident\r\n ity\r\n\r\n")
            .expect("a complete head records");
        assert!(!coding.is_identity());
    }

    #[test]
    fn malformed_status_line_records_nothing() {
        assert_eq!(recorded(b"GARBAGE\r\nContent-Encoding: gzip\r\n\r\n"), None);
        assert_eq!(recorded(b"HTTP/1.1 OK\r\n\r\n"), None);
    }

    #[test]
    fn oversized_head_records_nothing() {
        let mut recorder = ResponseHeadRecorder::new();
        // A head that never terminates within the cap: no coding.
        let filler = vec![b'x'; MAX_HEAD_BYTES + 1];
        assert_eq!(recorder.feed(&filler), None);
        assert_eq!(recorder.feed(b"\r\n\r\n"), None);
    }

    #[test]
    fn leading_blank_lines_before_status_line_record() {
        // httparse skips blank lines before the status line, so
        // the recorder must too: a response whose head starts with
        // blank lines still records its coding.
        let coding = recorded(b"\r\n\r\nHTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n")
            .expect("a head with leading blank lines records");
        assert!(!coding.is_identity());
        let coding = recorded(b"\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .expect("a head with one leading blank line records");
        assert!(coding.is_identity());
    }

    #[test]
    fn leading_lf_only_blank_lines_before_status_line_record() {
        let coding =
            recorded(b"\n\nHTTP/1.1 200 OK\n\n").expect("a head with leading blank lines records");
        assert!(coding.is_identity());
    }

    #[test]
    fn leading_blank_lines_split_across_feeds_record() {
        // The blanks arrive before the status line, in separate
        // feeds: no complete head exists until the status line
        // and headers arrive.
        let mut recorder = ResponseHeadRecorder::new();
        assert_eq!(recorder.feed(b"\r\n"), None);
        assert_eq!(recorder.feed(b"\r\nHTTP/1.1 200 OK\r\n"), None);
        let coding = recorder
            .feed(b"Content-Encoding: gzip\r\n\r\n")
            .expect("the head completes");
        assert!(!coding.is_identity());
    }

    #[test]
    fn leading_blank_lines_before_interim_head_record() {
        // Blanks precede the interim head as well as the final
        // one: the interim head is skipped and the final head's
        // coding records.
        let coding = recorded(
            b"\r\nHTTP/1.1 100 Continue\r\n\r\n\r\nHTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n",
        )
        .expect("the final head records");
        assert!(!coding.is_identity());
    }

    #[test]
    fn blank_lines_alone_do_not_complete_the_head() {
        // Blank lines with no status line yet are not a head: the
        // recorder keeps waiting, and the head records once the
        // status line arrives.
        let mut recorder = ResponseHeadRecorder::new();
        assert_eq!(recorder.feed(b"\r\n\r\n"), None);
        let coding = recorder
            .feed(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n")
            .expect("the head completes after the blanks");
        assert!(!coding.is_identity());
    }

    #[test]
    fn whitespace_only_line_before_status_line_is_malformed() {
        // httparse skips only empty lines before the status line:
        // a line of spaces is not empty, so the head is malformed
        // and records nothing.
        assert_eq!(recorded(b" \r\nHTTP/1.1 200 OK\r\n\r\n"), None);
        assert_eq!(recorded(b"\t\r\nHTTP/1.1 200 OK\r\n\r\n"), None);
    }

    #[test]
    fn lf_only_line_endings_parse() {
        let coding = recorded(b"HTTP/1.1 200 OK\nContent-Encoding: gzip\n\n")
            .expect("a complete head records");
        assert!(!coding.is_identity());
    }

    #[test]
    fn empty_coding_is_identity() {
        assert!(OriginalCoding::default().is_identity());
        assert!(
            OriginalCoding {
                values: vec!["identity".to_string()]
            }
            .is_identity()
        );
        assert!(
            !OriginalCoding {
                values: vec!["identity".to_string(), "gzip".to_string()]
            }
            .is_identity()
        );
    }

    #[test]
    fn poisoned_slot_still_reads_and_writes() {
        // A holder panicking with the lock held poisons the
        // slot: reading and writing the recording recover the
        // guard instead of panicking the guard path.
        let slot = Arc::new(Mutex::new(Some(OriginalCoding::default())));
        let poison = Arc::clone(&slot);
        let joined = crate::env::spawn_thread(move || {
            let _guard = poison.lock().unwrap();
            panic!("poison the slot");
        })
        .join();
        assert!(joined.is_err());
        assert!(lock_coding_slot(&slot).is_some());
        *lock_coding_slot(&slot) = None;
        assert_eq!(*lock_coding_slot(&slot), None);
    }

    /// A controllable inner transport for the pump tests: its input
    /// buffer is preloaded, and `await_input` only counts calls —
    /// it never delivers new bytes, so the test distinguishes
    /// draining pending input from attempting I/O.
    #[derive(Debug)]
    struct StubTransport {
        bufs: LazyBuffers,
        await_calls: Arc<AtomicUsize>,
    }

    impl StubTransport {
        fn with_input(bytes: &[u8]) -> (Self, Arc<AtomicUsize>) {
            let calls = Arc::new(AtomicUsize::new(0));
            let mut bufs = LazyBuffers::new(bytes.len().max(1), 64);
            bufs.input_append_buf()[..bytes.len()].copy_from_slice(bytes);
            bufs.input_appended(bytes.len());
            (
                Self {
                    bufs,
                    await_calls: Arc::clone(&calls),
                },
                calls,
            )
        }
    }

    impl Transport for StubTransport {
        fn buffers(&mut self) -> &mut dyn Buffers {
            &mut self.bufs
        }

        fn transmit_output(
            &mut self,
            _amount: usize,
            _timeout: NextTimeout,
        ) -> Result<(), ureq::Error> {
            Ok(())
        }

        fn await_input(&mut self, _timeout: NextTimeout) -> Result<bool, ureq::Error> {
            self.await_calls.fetch_add(1, Ordering::SeqCst);
            Ok(false)
        }

        fn is_open(&mut self) -> bool {
            true
        }
    }

    #[test]
    fn new_transport_resets_the_shared_slot() {
        // A coding recorded by an earlier transport must not
        // survive into the next transport's guard read: creating
        // the transport wipes the slot.
        let slot = Arc::new(Mutex::new(Some(OriginalCoding {
            values: vec!["gzip".to_string()],
        })));
        let (stub, _) = StubTransport::with_input(b"");
        let _transport = RecordingTransport::new(Box::new(stub), Arc::clone(&slot), 64, 64);
        assert_eq!(*slot.lock().unwrap(), None);
    }

    #[test]
    fn retry_attempt_recording_does_not_survive_the_next_attempt() {
        // Attempt one records gzip; attempt two connects fresh,
        // which wipes the slot, and records identity — the guard
        // for attempt two must see attempt two's coding.
        let slot: Arc<Mutex<Option<OriginalCoding>>> = Arc::new(Mutex::new(None));
        let (stub, _) =
            StubTransport::with_input(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n");
        let mut first = RecordingTransport::new(Box::new(stub), Arc::clone(&slot), 64, 64);
        first.await_input(NextTimeout::default()).unwrap();
        assert!(!slot.lock().unwrap().as_ref().unwrap().is_identity());
        let (stub, _) = StubTransport::with_input(b"HTTP/1.1 200 OK\r\n\r\n");
        let mut second = RecordingTransport::new(Box::new(stub), Arc::clone(&slot), 64, 64);
        assert_eq!(*slot.lock().unwrap(), None);
        second.await_input(NextTimeout::default()).unwrap();
        assert!(
            slot.lock().unwrap().as_ref().unwrap().is_identity(),
            "the second attempt's recording replaces the first's"
        );
    }

    #[test]
    fn buffered_tail_drains_before_new_io() {
        // The inner input holds more than this transport's buffer:
        // the first call pumps one buffer-full and leaves the rest
        // in the inner input. Once the caller consumes the pumped
        // bytes, the next calls must drain the pending inner bytes
        // without attempting I/O on the inner transport — and only
        // once the inner input is empty is I/O attempted.
        let slot: Arc<Mutex<Option<OriginalCoding>>> = Arc::new(Mutex::new(None));
        let inner_bytes = b"HTTP/1.1 200 OK\r\n\r\n0123456789abcdef";
        let (stub, calls) = StubTransport::with_input(inner_bytes);
        let mut transport = RecordingTransport::new(Box::new(stub), Arc::clone(&slot), 8, 64);
        assert!(transport.await_input(NextTimeout::default()).unwrap());
        assert_eq!(transport.buffers().input(), b"HTTP/1.1");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "the first pump drains, never waits"
        );
        transport.buffers().input_consume(8);
        assert!(transport.await_input(NextTimeout::default()).unwrap());
        assert_eq!(transport.buffers().input(), b" 200 OK\r");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "pending bytes drain before I/O"
        );
        transport.buffers().input_consume(8);
        assert!(transport.await_input(NextTimeout::default()).unwrap());
        assert_eq!(transport.buffers().input(), b"\n\r\n01234");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "still draining, still no I/O"
        );
        // The head completed on this pump, so the slot holds the
        // identity coding.
        assert!(slot.lock().unwrap().as_ref().unwrap().is_identity());
        transport.buffers().input_consume(8);
        assert!(transport.await_input(NextTimeout::default()).unwrap());
        assert_eq!(transport.buffers().input(), b"56789abc");
        transport.buffers().input_consume(8);
        assert!(transport.await_input(NextTimeout::default()).unwrap());
        assert_eq!(transport.buffers().input(), b"def");
        transport.buffers().input_consume(3);
        // The inner input is empty now: only this call attempts I/O.
        assert!(!transport.await_input(NextTimeout::default()).unwrap());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "I/O is attempted once the drain is done"
        );
    }
}
