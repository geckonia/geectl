//! The HTTP client trait, with bounded timeouts.
//!
//! Every request geectl makes carries a bounded connect timeout, a
//! bounded read timeout, and a bounded total (global) deadline,
//! unconditional on library version. There is no unbounded request
//! anywhere. The timeout values are documented defaults, overridable
//! by explicit config, never by accident.
//!
//! The response body is capped (`MAX_BODY_BYTES`): a server that
//! answers with an unbounded body cannot grow geectl to OOM. A body
//! over the cap fails with `ServerError`.
//!
//! Retry policy (a single documented constant, not per-call-site
//! improvisation): only idempotent methods are retried (GET, HEAD, PUT).
//! POST, PATCH, and DELETE are never retried: no idempotency-key
//! mechanism exists, so a retried mutation cannot prove it applied
//! once. A retried delete cannot tell "the
//! first attempt never ran" from "the first attempt deleted it and the
//! response was lost", so the second attempt 404s and a successful
//! delete reads as a failure. `post_json` never retries — a retried
//! mutation can create a duplicate.
//! Within a retryable method, only transient failures are retried
//! (transport errors, and the retryable HTTP response statuses
//! 408 and 5xx). A 429 is the server telling us to slow down:
//! it retries only when the server names the wait in a
//! `Retry-After` delta-seconds header within
//! [`MAX_RETRY_AFTER`], and the wait honoured is at least that
//! long; a 429 without a usable `Retry-After` returns at once
//! as `RateLimited`, because blind backoff retries against a
//! throttling server only deepen the throttle. A `Retry-After`
//! on a 5xx (503 in practice) is likewise a floor on the wait,
//! and one past [`MAX_RETRY_AFTER`] returns the error instead
//! of retrying sooner than the server asked. A timeout before a response arrives — the client
//! giving up before the server answered — retries for a download
//! (`get_to_file`) and for PUT: a timed-out PUT repeats safely
//! because PUT is idempotent. A timeout while reading the response
//! body retries only for a download: a stalled transfer restarts
//! from scratch, while a PUT's response-body read failure is
//! terminal. On a GET read into memory a request timeout returns at
//! once — the attempt already consumed the timeout budget, and
//! retrying it multiplies the documented total into a multi-minute
//! stall. An HTTP 408 response is not a request timeout: the server
//! answered, so it retries as a response status on any retry-enabled
//! path.
//! Client errors (other 4xx), auth failures, TLS
//! failures, and deterministic pre-send refusals (a bad URI,
//! an invalid proxy URL) are returned immediately.

//!
//! Proxy: the client honours the proxy environment, read
//! through `crate::env` like every other variable, so a test
//! pin reaches the client exactly as a process value does.
//! `ALL_PROXY`, `all_proxy`, `HTTPS_PROXY`, `https_proxy`,
//! `HTTP_PROXY`, `http_proxy` are tried in that order; the first
//! set variable with a valid URI wins, and one proxy serves all
//! requests. A malformed URI is skipped in favour of the next
//! variable; no proxy only when every set variable is malformed.
//! `NO_PROXY` / `no_proxy` lists hosts that connect directly: exact hosts,
//! `*.suffix` / `.suffix` matches, `*` for all, trailing-`*` / trailing-dot forms.
//! Entries are matched verbatim: surrounding spaces are not
//! trimmed, so `NO_PROXY=localhost, 127.0.0.1` leaves the second
//! entry unmatched. Loopback targets go through the proxy too
//! unless `NO_PROXY` lists them — a cleartext loopback request
//! with credentials exposes its `Authorization` header (or
//! its session `Cookie` header) to the proxy. Credentials otherwise never travel to the proxy: auth
//! still comes only from the [`AuthProvider`] seam. A proxy URL
//! carrying userinfo is a different matter: ureq sends it to the
//! proxy as `Proxy-Authorization: Basic` on CONNECT. SOCKS proxies
//! (`socks5://`, `socks4://`) are honoured too.
//!
//! Session cookies: a 2xx response to a Basic- or
//! Signature-authenticated request can carry a session cookie,
//! and the next request to the same origin for the same login
//! sends that cookie instead of the `Authorization` header,
//! sparing the server a credential verification per request
//! (see `crate::session_cookie`). A non-2xx response proves no
//! authenticated session and stores nothing. A 401 on a
//! cookie-authenticated request drops the cookie and retries
//! the request once with the credential — including a
//! non-retryable mutation, which a 401 refused before it ran.
//! Unauthenticated and token-authenticated requests never send
//! or store a session cookie.
//!
//! Signature auth: a username + SSH key credential (see
//! `crate::signature_auth`) answers the server's 401
//! `WWW-Authenticate: Signature` challenge by signing it and
//! retrying once, on every method — the 401 refused the
//! request before it ran, so the retry cannot duplicate a
//! mutation. The challenge realm is remembered per origin and
//! login, so later requests sign proactively instead of paying
//! a 401 first; a 401 on a proactively signed request is
//! answered once from the fresh challenge, and a second 401
//! fails closed.
//! The first request to an origin in a process goes unsigned
//! to draw the challenge: a server that answers it without a
//! signable challenge — including a success served
//! anonymously — is refused, never silently served as the
//! anonymous view. An unsigned mutation answered with a
//! success, or with an ambiguous failure (408, 5xx), may have
//! applied anonymously, so its refusal carries the
//! may-have-applied signal; a definitive refusal (a 401
//! without a challenge, a 403, a redirect) proves nothing
//! applied and carries none.
//!
//! Auth breaker: a credential rejected with 401 is not
//! presented again — the first 401 trips a per-credential,
//! per-origin circuit breaker, persisted across processes
//! for one hour, and later requests carrying that credential
//! are refused locally (see `crate::auth_breaker`). A changed
//! credential probes at once; a 403, a proxy 407, a
//! session-cookie 401, and the unsigned first attempt of a
//! Signature credential never trip it. A designated recovery
//! request ([`HttpClient::get_with_recovery`]) runs past the
//! in-process bound on consecutive 401s after a proven
//! success, never past a trip.
//!
//! Non-2xx statuses are converted to a [`crate::error::GeectlError`] at
//! this layer, before any caller sees the body, so callers never have to
//! remember to check the status.

use crate::auth::{
    AuthProvider, Credentials, validate_basic, validate_bearer_token, validate_signature_username,
};
use crate::auth_breaker::{AuthBreaker, BreakerAdmission, BreakerKey};
use crate::debug::{Debug, strip_terminal_controls};
use crate::error::{ErrorKind, GeectlError, RetryAfterSignal};
use crate::http_recording::{OriginalCoding, RecordingConnector, lock_coding_slot};
use crate::metrics;
use crate::session_cookie::{SessionCookies, SessionKey};
use crate::signature_auth;
use crate::text::decode_mixed_utf8;
use crate::url::{sanitize_url_for_error, url_path};
use crate::xml::{XmlDoc, scan_tag, xml_unescape};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{
    ConnectProxyConnector, ConnectionDetails, Connector, NextTimeout, RustlsConnector,
    SocksConnector, TcpConnector, Transport,
};

/// Default connect timeout: 10 seconds.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default read timeout: 30 seconds.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Default total deadline for one request: 60 seconds. This bounds a
/// single attempt end to end (DNS, connect, TLS, headers, body), so a
/// slow drip that keeps resetting the per-read timeout still ends.
pub const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(60);
/// Event-stream read timeout: 90 seconds. A server-sent event
/// feed idles between events, so the per-read timeout must exceed
/// the idle gaps, and a long-lived stream has no global deadline:
/// the 30 s read / 60 s total defaults would cut it mid-wait and
/// the flag would degrade to plain polling.
const EVENT_STREAM_READ_TIMEOUT: Duration = Duration::from_secs(90);
/// Maximum response body accepted: 100 MiB. A body over this fails with
/// `ServerError` instead of growing the process without bound; a
/// streaming read for larger bodies is tracked in #1465.
pub const MAX_BODY_BYTES: usize =
    opensuse_source_validator::changelog::validate::MAX_VALIDATOR_FILE_BYTES;
/// Maximum number of redirects a mirror download follows: the
/// download mirror answers one redirect to its backing store, and a
/// chain longer than this is a loop or a misconfiguration, never a
/// mirror. A chain past the limit is a mirror failure (the caller
/// falls back to the API), not a build failure.
pub const MAX_MIRROR_REDIRECTS: usize = 5;
/// Maximum streamed mirror RPM accepted: 1 GiB. A dep RPM over this
/// is not downloaded from the mirror at all — the mirror attempt
/// fails and the caller falls back to the API, whose streamed dep
/// download is capped at the cache bound (floored at this bound)
/// — so the cap never breaks a build, it only bounds what a
/// hostile mirror can make geectl write to disk. 1 GiB is far
/// above any published dep RPM and far below the cache volume.
pub const MAX_MIRROR_RPM_BYTES: u64 = 1024 * 1024 * 1024;

/// Bounded timeouts for a request. All three are always set; there is
/// no "no timeout" state.
#[derive(Debug, Clone, Copy)]
pub struct Timeout {
    pub connect: Duration,
    pub read: Duration,
    /// End-to-end deadline for one attempt (see `DEFAULT_TOTAL_TIMEOUT`).
    pub total: Duration,
}

impl Default for Timeout {
    fn default() -> Self {
        Timeout {
            connect: DEFAULT_CONNECT_TIMEOUT,
            read: DEFAULT_READ_TIMEOUT,
            total: DEFAULT_TOTAL_TIMEOUT,
        }
    }
}

impl Timeout {
    /// Create a timeout, enforcing the invariants `Default` upholds:
    /// every timeout is non-zero, and the total deadline exceeds a
    /// single read. A manually built `Timeout` with a zero, or with a
    /// total no larger than a read, would compile to an immediate
    /// deadline, so it fails here instead of at the first request.
    pub fn new(connect: Duration, read: Duration, total: Duration) -> Result<Self, GeectlError> {
        let timeout = Timeout {
            connect,
            read,
            total,
        };
        timeout.validate()?;
        Ok(timeout)
    }

    /// Enforce the timeout invariants: non-zero, and total exceeds read.
    pub fn validate(&self) -> Result<(), GeectlError> {
        if self.connect.is_zero() || self.read.is_zero() || self.total.is_zero() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "timeouts must be non-zero",
            ));
        }
        if self.total <= self.read {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "total timeout must exceed the read timeout",
            ));
        }
        Ok(())
    }
}

/// The retry policy, as a single documented constant. `max_retries` is the
/// number of retries after the first attempt; `backoff_base` is the delay
/// before the first retry, doubled on each subsequent retry.
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub max_retries: u32,
    pub backoff_base: Duration,
}

/// Retry only idempotent methods, up to 3 times, starting at 1 second and
/// doubling. POST is never in this set.
pub const RETRY_POLICY: RetryPolicy = RetryPolicy {
    max_retries: 3,
    backoff_base: Duration::from_secs(1),
};

/// The longest `Retry-After` wait a retry honours: a server
/// asking for longer than this gets its error returned to the
/// caller (which can schedule around the throttle) instead of
/// a retry sooner than asked or a multi-minute stall inside
/// one call.
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);

/// The `Retry-After` a response names, delta-seconds form
/// only: the HTTP-date form is not hand-parsed, it reads as
/// [`RetryAfterSignal::Unusable`]. Repeated fields and the
/// comma-combined form of them name the longest wait; a
/// present but unusable field or piece (empty, non-digit,
/// or not text) makes the whole signal unusable, so a
/// usable sibling never understates the wait. An
/// overflowing digit string saturates at a week — past
/// every cap, without surfacing a duration a caller's
/// arithmetic can overflow on — never wraps small. The one
/// parser for every transport path, the bounded GET
/// included, so the tri-state cannot drift between them.
pub(crate) fn parse_retry_after(headers: &ureq::http::HeaderMap) -> RetryAfterSignal {
    let mut named: Option<Duration> = None;
    for value in headers.get_all(ureq::http::header::RETRY_AFTER) {
        let Ok(value) = value.to_str() else {
            return RetryAfterSignal::Unusable;
        };
        for piece in value.split(',') {
            let piece = piece.trim();
            if piece.is_empty() || !piece.bytes().all(|b| b.is_ascii_digit()) {
                return RetryAfterSignal::Unusable;
            }
            let secs = piece.parse::<u64>().unwrap_or(u64::MAX).min(7 * 86_400);
            named = Some(named.map_or(Duration::from_secs(secs), |prev: Duration| {
                prev.max(Duration::from_secs(secs))
            }));
        }
    }
    match named {
        Some(wait) => RetryAfterSignal::Wait(wait),
        None => RetryAfterSignal::Absent,
    }
}

/// The wait before retrying a transient status, or `None`
/// when the status must not retry: a 429 retries only with
/// a named wait within [`MAX_RETRY_AFTER`]; a named wait
/// past the cap, or a present-but-unusable header, refuses
/// the retry for any status rather than re-asking sooner
/// than the server asked. The wait is the longer of the
/// policy backoff and the server's named wait.
fn retry_delay(status: u16, retry_after: RetryAfterSignal, attempt: u32) -> Option<Duration> {
    match retry_after {
        RetryAfterSignal::Wait(wait) if wait > MAX_RETRY_AFTER => None,
        RetryAfterSignal::Wait(wait) => Some(RETRY_POLICY.backoff_for(attempt).max(wait)),
        RetryAfterSignal::Unusable => None,
        RetryAfterSignal::Absent if status == 429 => None,
        RetryAfterSignal::Absent => Some(RETRY_POLICY.backoff_for(attempt)),
    }
}

/// The wait before an outer cadence loop (changestate, the
/// registration waits, the convert poll) re-issues after
/// `err`, or `None` when it must not re-issue at all: the
/// same admission the transport applies, read off the
/// signal the error carries. An unusable header, a named
/// wait past [`MAX_RETRY_AFTER`], and a headerless 429 all
/// refuse — the caller returns the error for scheduling
/// around the throttle instead of re-asking sooner than
/// the server asked. A named wait within the cap floors
/// the loop's own cadence (`floor`).
pub fn cadence_retry_delay(
    signal: RetryAfterSignal,
    kind: ErrorKind,
    floor: Duration,
) -> Option<Duration> {
    match signal {
        RetryAfterSignal::Wait(wait) if wait > MAX_RETRY_AFTER => None,
        RetryAfterSignal::Wait(wait) => Some(floor.max(wait)),
        RetryAfterSignal::Unusable => None,
        RetryAfterSignal::Absent if kind == ErrorKind::RateLimited => None,
        RetryAfterSignal::Absent => Some(floor),
    }
}

impl RetryPolicy {
    /// The backoff before retrying attempt `attempt` (0-based):
    /// the base doubled per attempt — 1s, 2s, 4s, 8s with the
    /// default policy. One home for the computation, so the loop
    /// and its debug lines cannot disagree about the wait.
    pub fn backoff_for(&self, attempt: u32) -> Duration {
        self.backoff_base * 2u32.pow(attempt)
    }
}

/// True when the method may be retried (see the retry policy
/// in the module docs).
pub fn is_retryable_method(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "PUT")
}

/// The kind and attempt label for a ureq error that is not TLS, a
/// timeout, or an io error: pre-send transport failures (DNS,
/// connection, proxy) are network errors — the request never
/// left, so nothing could have applied — a request ureq refused
/// to build or send (a bad URI, an invalid header, an https-only
/// refusal) is the caller's invalid input, and anything else is a
/// server error.
fn ureq_other_error(error: &ureq::Error) -> (ErrorKind, &'static str) {
    match error {
        ureq::Error::HostNotFound
        | ureq::Error::ConnectionFailed
        | ureq::Error::InvalidProxyUrl
        | ureq::Error::ConnectProxyFailed(_) => (ErrorKind::NetworkError, "network error"),
        ureq::Error::BadUri(_) | ureq::Error::Http(_) | ureq::Error::RequireHttpsOnly(_) => {
            (ErrorKind::InvalidInput, "invalid request")
        }
        ureq::Error::TlsRequired => (ErrorKind::TlsError, "TLS error"),
        _ => (ErrorKind::ServerError, "server error"),
    }
}

/// True when an io error kind proves the connect never
/// completed: refused, denied, unreachable, down, or no local
/// address. A refused or firewall-denied connection arrives as
/// an io error, not `ConnectionFailed`. Kinds a sent attempt
/// can also produce (reset, broken pipe, unexpected EOF,
/// invalid data) are not in this list: without phase evidence
/// they count as sent.
fn io_error_is_pre_send(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::NetworkDown
            | std::io::ErrorKind::AddrNotAvailable
    )
}

/// True when a ureq error proves the HTTP request was never sent:
/// the URI or headers were refused, DNS or the connection (direct
/// or via proxy) failed, the TLS handshake failed, or the
/// resolve/connect phase timed out. Such an attempt records no
/// `http_requests` (see [`crate::metrics`]): counting it would
/// read a DNS outage as sent requests and retries. Every other
/// outcome — a response, an io error after connect, a timeout in
/// a later phase, a protocol error — means the attempt reached
/// the wire or may have, so it counts as sent. An error marked
/// by [`PhaseConnector`] or [`PhaseResolver`] carries its phase
/// with it: it escaped connection setup, so it is pre-send
/// whatever shape it has — a TLS handshake failure arrives as
/// an io error (`InvalidData`, `UnexpectedEof`), not as a TLS
/// variant, and a global deadline firing during resolve or
/// connect is still a pre-send timeout.
fn ureq_error_is_pre_send(error: &ureq::Error) -> bool {
    if pre_send_marker(error).is_some() {
        return true;
    }
    if let ureq::Error::Io(io_error) = error {
        return io_error_is_pre_send(io_error.kind());
    }
    matches!(
        error,
        ureq::Error::BadUri(_)
            | ureq::Error::Http(_)
            | ureq::Error::HostNotFound
            | ureq::Error::ConnectionFailed
            | ureq::Error::InvalidProxyUrl
            | ureq::Error::ConnectProxyFailed(_)
            | ureq::Error::RequireHttpsOnly(_)
            | ureq::Error::Tls(_)
            | ureq::Error::Rustls(_)
            | ureq::Error::Pem(_)
            | ureq::Error::TlsRequired
            | ureq::Error::Timeout(ureq::Timeout::Resolve | ureq::Timeout::Connect)
    )
}

/// True when a deterministic pre-send refusal makes a retry
/// pointless: the same URI, headers, proxy URL, or scheme refusal
/// fails identically on every attempt, like a TLS failure. DNS,
/// connection, and proxy-connect failures are transient and keep
/// retrying.
fn ureq_error_is_deterministic_pre_send(error: &ureq::Error) -> bool {
    if let Some(marker) = pre_send_marker(error) {
        return ureq_error_is_deterministic_pre_send(&marker.inner);
    }
    matches!(
        error,
        ureq::Error::BadUri(_)
            | ureq::Error::Http(_)
            | ureq::Error::InvalidProxyUrl
            | ureq::Error::RequireHttpsOnly(_)
            | ureq::Error::TlsRequired
    )
}

/// A send failure that escaped connection setup — resolving or
/// connecting, including proxy negotiation and the TLS
/// handshake — so the HTTP request was never sent. The phase
/// travels inside the error (see [`PhaseConnector`] and
/// [`PhaseResolver`]): no shared state correlates an attempt
/// with its outcome, so concurrent calls cannot cross-mark
/// each other, and a pooled connection that fails after reuse
/// carries no marker and counts as sent. `tls_handshake` marks
/// the failure as a TLS handshake failure, which maps to
/// `TlsError` and never retries, like the TLS error variants.
#[derive(Debug)]
struct PreSendError {
    inner: ureq::Error,
    tls_handshake: bool,
}

impl std::fmt::Display for PreSendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.inner)
    }
}

impl std::error::Error for PreSendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.inner)
    }
}

/// The pre-send marker on `error`, when connection setup
/// produced it.
fn pre_send_marker(error: &ureq::Error) -> Option<&PreSendError> {
    match error {
        ureq::Error::Other(inner) => inner.downcast_ref::<PreSendError>(),
        _ => None,
    }
}

/// Mark `error` as a pre-send failure from connection setup.
fn mark_pre_send(error: ureq::Error, tls_handshake: bool) -> ureq::Error {
    ureq::Error::Other(Box::new(PreSendError {
        inner: error,
        tls_handshake,
    }))
}

/// Mark an error that escaped the connect phase — TCP and
/// proxy negotiation run inside it — as pre-send. An
/// already-marked error keeps its first marking: a CONNECT
/// proxy connection re-enters the connector for the proxy
/// itself, and that inner phase (a failed proxy connection, a
/// TLS failure to an `https://` proxy) is the one that failed,
/// not the outer target phase; the TLS handshake marks itself
/// in [`TlsPhaseConnector`], inside this phase. TLS variants
/// already classify as pre-send TLS failures and pass through.
fn connect_phase_error(error: ureq::Error) -> ureq::Error {
    if pre_send_marker(&error).is_some() {
        return error;
    }
    match error {
        ureq::Error::Tls(_)
        | ureq::Error::Rustls(_)
        | ureq::Error::Pem(_)
        | ureq::Error::TlsRequired => error,
        ureq::Error::Io(io_error) if io_error.kind() == std::io::ErrorKind::TimedOut => {
            mark_pre_send(
                ureq::Error::Timeout(io_timeout_phase(&io_error, ureq::Timeout::Connect)),
                false,
            )
        }
        error => mark_pre_send(error, false),
    }
}

/// The timeout phase an io `TimedOut` carries, when it wraps a
/// ureq timeout (the TLS handshake surfaces its connect timeout
/// that way); `fallback` is the phase the caller was in.
fn io_timeout_phase(io_error: &std::io::Error, fallback: ureq::Timeout) -> ureq::Timeout {
    io_error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ureq::Error>())
        .and_then(|error| match error {
            ureq::Error::Timeout(phase) => Some(*phase),
            _ => None,
        })
        .unwrap_or(fallback)
}

/// Mark an error that escaped the TLS connector as a TLS
/// handshake failure. The handshake runs inside that connector
/// and nowhere else, so its io failures — corrupt or alert
/// bytes, the peer closing mid-handshake, writing the
/// ClientHello to a closed socket — are TLS failures by phase,
/// whatever io kind they carry; proxy negotiation and plain
/// connect failures never reach it and stay network errors.
/// TLS variants already classify as TLS failures and pass
/// through.
fn tls_phase_error(error: ureq::Error) -> ureq::Error {
    if pre_send_marker(&error).is_some() {
        return error;
    }
    match error {
        ureq::Error::Tls(_)
        | ureq::Error::Rustls(_)
        | ureq::Error::Pem(_)
        | ureq::Error::TlsRequired => error,
        // A handshake that stalls is a connect timeout, not a
        // TLS failure: it follows the timeout policy.
        ureq::Error::Timeout(_) => mark_pre_send(error, false),
        ureq::Error::Io(io_error) if io_error.kind() == std::io::ErrorKind::TimedOut => {
            mark_pre_send(
                ureq::Error::Timeout(io_timeout_phase(&io_error, ureq::Timeout::Connect)),
                false,
            )
        }
        error => mark_pre_send(error, true),
    }
}

/// Mark an error that escaped hostname resolution as pre-send:
/// DNS failures and resolve timeouts — including a global
/// deadline firing while resolving — never sent the request.
fn resolve_phase_error(error: ureq::Error) -> ureq::Error {
    if pre_send_marker(&error).is_some() {
        return error;
    }
    match error {
        ureq::Error::Io(io_error) if io_error.kind() == std::io::ErrorKind::TimedOut => {
            mark_pre_send(
                ureq::Error::Timeout(io_timeout_phase(&io_error, ureq::Timeout::Resolve)),
                false,
            )
        }
        error => mark_pre_send(error, false),
    }
}

/// A connector wrapper that marks every connect-phase failure
/// pre-send (see [`connect_phase_error`]). Every agent this
/// client builds runs through it, so every executor — retry,
/// single-attempt, mirror, event stream, capped read —
/// classifies handshake and connect failures by phase, not by
/// error shape alone.
#[derive(Debug)]
struct PhaseConnector<C> {
    inner: C,
}

impl<C: Connector> Connector for PhaseConnector<C> {
    type Out = C::Out;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<()>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        self.inner
            .connect(details, chained)
            .map_err(connect_phase_error)
    }
}

/// A resolver wrapper that marks every resolve-phase failure
/// pre-send (see [`resolve_phase_error`]).
#[derive(Debug)]
struct PhaseResolver<R> {
    inner: R,
}

impl<R: Resolver> Resolver for PhaseResolver<R> {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        self.inner
            .resolve(uri, config, timeout)
            .map_err(resolve_phase_error)
    }
}

/// A connector wrapper around the TLS connector that marks
/// its failures as TLS handshake failures (see
/// [`tls_phase_error`]).
#[derive(Debug)]
struct TlsPhaseConnector<C> {
    inner: C,
}

impl<In: Transport, C: Connector<In>> Connector<In> for TlsPhaseConnector<C> {
    type Out = C::Out;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        self.inner
            .connect(details, chained)
            .map_err(tls_phase_error)
    }
}

/// The connector chain every agent connects through: SOCKS,
/// CONNECT proxy, TCP, then TLS — the chain ureq's default
/// connector builds for the features this crate enables
/// (`socks-proxy`, `rustls` in `Cargo.toml`), spelled out so
/// the TLS connector can carry its phase marker. A feature
/// change removes a connector type and fails compilation here,
/// rather than silently changing what connects.
fn connector_chain() -> impl Connector {
    ().chain(SocksConnector::default())
        .chain(ConnectProxyConnector::default())
        .chain(TcpConnector::default())
        .chain(TlsPhaseConnector {
            inner: RustlsConnector::default(),
        })
}

/// Whether a classified send failure may retry in the retry
/// loop: never, within the retry budget, or only where the
/// caller retries timeouts (a download, a PUT).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendRetry {
    Immediate,
    Retry,
    TimeoutPolicy,
}

/// One send failure, classified once for every executor: the
/// error kind and message the caller sees, the debug attempt
/// label, whether a mutation may have applied, and whether
/// the retry loop may re-issue it. Whether the attempt was
/// sent is [`ureq_error_is_pre_send`], which the counters use.
/// `io_error_kind` is the kind a lost response carries (a
/// network error for a read, a server error for a PUT).
struct ClassifiedSendError {
    kind: ErrorKind,
    label: &'static str,
    message: String,
    ambiguous: bool,
    retry: SendRetry,
}

/// Classify a ureq send failure (see [`ClassifiedSendError`]).
/// TLS failures and deterministic pre-send refusals return at
/// once; a timeout follows the caller's timeout policy; every
/// other failure retries within the budget. Only a failure
/// that reached the wire can have applied a mutation.
fn classify_send_error(
    error: &ureq::Error,
    io_error_kind: ErrorKind,
    url: &str,
) -> ClassifiedSendError {
    classify_send_error_in_phase(error, io_error_kind, url, false)
}

fn classify_send_error_in_phase(
    error: &ureq::Error,
    io_error_kind: ErrorKind,
    url: &str,
    phase_pre_send: bool,
) -> ClassifiedSendError {
    if let Some(marker) = pre_send_marker(error) {
        if marker.tls_handshake {
            let message = match &marker.inner {
                ureq::Error::Io(io_error) => io_error.to_string(),
                inner => inner.to_string(),
            };
            return ClassifiedSendError {
                kind: ErrorKind::TlsError,
                label: "TLS error",
                message: format!("TLS error: {message}"),
                ambiguous: false,
                retry: SendRetry::Immediate,
            };
        }
        return classify_send_error_in_phase(&marker.inner, io_error_kind, url, true);
    }
    let tls = |message: String| ClassifiedSendError {
        kind: ErrorKind::TlsError,
        label: "TLS error",
        message,
        ambiguous: false,
        retry: SendRetry::Immediate,
    };
    match error {
        ureq::Error::Tls(msg) => tls(format!("TLS error: {msg}")),
        ureq::Error::Rustls(e) => tls(format!("TLS error: {e}")),
        ureq::Error::Pem(e) => tls(format!("TLS error: {e}")),
        ureq::Error::Timeout(phase) => {
            let pre_send =
                phase_pre_send || matches!(phase, ureq::Timeout::Resolve | ureq::Timeout::Connect);
            ClassifiedSendError {
                kind: ErrorKind::Timeout,
                label: "timeout",
                message: format!("request to {} timed out", sanitize_url_for_error(url)),
                ambiguous: !pre_send,
                retry: SendRetry::TimeoutPolicy,
            }
        }
        ureq::Error::Io(io_error) => {
            let pre_send = phase_pre_send || io_error_is_pre_send(io_error.kind());
            // A post-send `InvalidData` is the server speaking
            // malformed HTTP (ureq-proto rejects bad transfer
            // framing before the response reaches the caller):
            // a deterministic server error, never a transient
            // network failure worth retrying. Pre-send shapes
            // keep the caller kind: a proxy or handshake speaking
            // garbage is classified by phase above.
            if !pre_send && io_error.kind() == std::io::ErrorKind::InvalidData {
                return ClassifiedSendError {
                    kind: ErrorKind::ServerError,
                    label: "server error",
                    message: io_error.to_string(),
                    ambiguous: true,
                    retry: SendRetry::Immediate,
                };
            }
            ClassifiedSendError {
                kind: io_error_kind,
                label: "network error",
                message: io_error.to_string(),
                ambiguous: !pre_send
                    && matches!(io_error_kind, ErrorKind::Timeout | ErrorKind::ServerError),
                retry: SendRetry::Retry,
            }
        }
        other => {
            let (kind, label) = ureq_other_error(other);
            let pre_send = phase_pre_send || ureq_error_is_pre_send(other);
            ClassifiedSendError {
                kind,
                label,
                message: other.to_string(),
                ambiguous: !pre_send && matches!(kind, ErrorKind::Timeout | ErrorKind::ServerError),
                // A protocol error is the server speaking
                // malformed HTTP (bad transfer framing, invalid
                // chunked coding): deterministic, so retrying
                // only repeats the refusal — and masks it behind
                // whatever the retry hits.
                retry: if ureq_error_is_deterministic_pre_send(other)
                    || (!pre_send && matches!(other, ureq::Error::Protocol(_)))
                {
                    SendRetry::Immediate
                } else {
                    SendRetry::Retry
                },
            }
        }
    }
}

/// True when a send outcome counts as a sent attempt (see
/// [`ureq_error_is_pre_send`]).
fn send_outcome_was_sent<T>(result: &Result<T, ureq::Error>) -> bool {
    match result {
        Ok(_) => true,
        Err(error) => !ureq_error_is_pre_send(error),
    }
}

/// Record one attempt in `http_requests` (and `http_retries`
/// when `retry`) if it was sent; a pre-send failure records
/// nothing. Returns whether the attempt was sent, so the retry
/// loop can count retries among sent attempts only.
fn record_attempt_if_sent<T>(result: &Result<T, ureq::Error>, retry: bool) -> bool {
    let sent = send_outcome_was_sent(result);
    if sent {
        metrics::global().record_http_request(retry);
    }
    sent
}

/// True when a body-read failure may retry within [`RETRY_POLICY`]:
/// a transport failure always retries; a timeout retries only for
/// a download (`retry_timeouts`) — the read already consumed the
/// timeout budget, and retrying it on an in-memory read multiplies
/// the documented total into a multi-minute stall. Anything else
/// fails the same way on every attempt, so retrying it only
/// repeats the failure.
fn is_retryable_body_error(e: &GeectlError, retry_timeouts: bool) -> bool {
    match e.kind() {
        ErrorKind::NetworkError => true,
        ErrorKind::Timeout => retry_timeouts,
        _ => false,
    }
}

/// True when an I/O error from a body read is a timeout: a bare
/// `TimedOut`, or a ureq timeout wrapped as the error's source.
/// ureq's body reader converts its `Error::Timeout` into an
/// `io::Error` of kind `Other` carrying the timeout
/// (`Error::into_io`), so the kind alone does not say timeout —
/// the wrapped error is checked.
fn is_read_timeout(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::TimedOut {
        return true;
    }
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<ureq::Error>())
        .is_some_and(|error| matches!(error, ureq::Error::Timeout(_)))
}

/// True when a body-read I/O error is the server speaking
/// malformed HTTP: bad chunk framing or a corrupt coded body.
/// ureq surfaces those as `Error::Protocol` / `Error::Decompress`
/// wrapped by `into_io` as kind `Other`, so the wrapped error is
/// checked, like the timeout in [`is_read_timeout`]; a bare
/// `InvalidData` (a corrupt TLS record mid-body) is the same
/// class.
fn is_malformed_body_error(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::InvalidData
        || e.get_ref()
            .and_then(|inner| inner.downcast_ref::<ureq::Error>())
            .is_some_and(|error| {
                matches!(
                    error,
                    ureq::Error::Protocol(_) | ureq::Error::Decompress(_, _)
                )
            })
}

/// Map a body-read I/O error: a timeout is a timeout, malformed
/// framing is a server error, anything else a network error — so
/// a stalled transfer is distinguishable from a severed one
/// wherever a body is read.
fn body_read_error(e: std::io::Error) -> GeectlError {
    let kind = if is_read_timeout(&e) {
        ErrorKind::Timeout
    } else if is_malformed_body_error(&e) {
        ErrorKind::ServerError
    } else {
        ErrorKind::NetworkError
    };
    GeectlError::new(kind, e.to_string())
}

/// The phase of a streaming download that failed: the error kind
/// depends on it — a read failure is the network, a write failure is
/// the disk, and the two must not share one error kind.
enum DownloadIoPhase {
    Create,
    Read,
    Write,
    Sync,
}

/// Map a streaming-download I/O error by phase, naming the file: a
/// read failure is the network (or a timeout), a write or sync
/// failure is the disk, and creating over an existing destination
/// is `AlreadyExists`.
fn download_io_error(phase: DownloadIoPhase, path: &Path, e: &std::io::Error) -> GeectlError {
    let (kind, message) = match phase {
        DownloadIoPhase::Create => {
            let kind = if e.kind() == std::io::ErrorKind::AlreadyExists {
                ErrorKind::AlreadyExists
            } else {
                ErrorKind::InternalError
            };
            (
                kind,
                format!("cannot create download file {}: {e}", path.display()),
            )
        }
        DownloadIoPhase::Read => {
            let kind = if is_read_timeout(e) {
                ErrorKind::Timeout
            } else if is_malformed_body_error(e) {
                ErrorKind::ServerError
            } else {
                ErrorKind::NetworkError
            };
            (
                kind,
                format!("cannot read download body for {}: {e}", path.display()),
            )
        }
        DownloadIoPhase::Write => (
            ErrorKind::InternalError,
            format!("cannot write download file {}: {e}", path.display()),
        ),
        DownloadIoPhase::Sync => (
            ErrorKind::InternalError,
            format!("cannot sync download file {}: {e}", path.display()),
        ),
    };
    GeectlError::new(kind, message)
}

/// The HTTP client interface. Implementations are synchronous and return
/// the response body as a string on a 2xx status, or a [`GeectlError`].
/// `get` uses the client's configured credentials (from its
/// [`AuthProvider`], or none); `get_with`, `get_bytes`, `post`,
/// `post_text`, and `delete` take explicit credentials, for callers
/// that resolve them
/// per request (e.g. the OBS operations, which pass their resolved
/// credentials to every call, public route or authenticated route).
/// `get` and `get_with` ask for `application/xml`: the API answers
/// XML, and a path the WebUI also serves (the owner search proved it)
/// would otherwise come back as an HTML page. `get_with_headers`
/// carries extra request headers instead — for JSON APIs, an
/// identifying `User-Agent` and `Accept: application/json`. It never
/// sends credentials: the JSON APIs it reads are public, so no
/// credentials travel to them.
/// `get_bytes` sends no `Accept` header: a binary download is not an XML document, and
/// asking for XML could invite an XML error document in place of the
/// file.
/// `post` sends the body as `application/xml`, `post_text` as
/// `text/plain` (the request `changestate` comment, which the server
/// reads as the raw body); both, and `delete`, are never retried.
/// `put` sends the body as `application/xml` (a project or package
/// `_meta` document) and IS retried: PUT is idempotent — re-PUTting
/// the same `_meta` returns the same 200 — so a transient failure
/// retries like GET. `put_file` sends the body as
/// `application/octet-stream` (a source file) and IS retried like
/// `put`: re-PUTting the same file stores the same bytes.
/// `post_json` sends the body as `application/json` and resolves
/// credentials from the client's auth seam instead;
/// `post_json_with` is the same POST with explicit credentials, for
/// callers that hold their own credentials (the Gitea client, whose
/// Bearer must be the single source for every call it makes —
/// a `post_json` here would silently fork as whoever the HTTP
/// client's seam resolves, not as the Gitea client's token).
/// The mutation methods (`post`, `post_text`, `post_json`,
/// `post_json_with`, `put`, `put_json_with`, `put_file`, `delete`,
/// `patch_json_with`) all ask for
/// `application/xml` (`Accept` header): a path that exists in both
/// the API and WebUI route sets serves the WebUI HTML page unless
/// the request asks for XML.
/// Shared across threads by the parallel dep download: the
/// production client is thread-safe, and the test fake guards
/// its state with a mutex for the same reason.
pub trait HttpClient: Sync {
    fn get(&self, url: &str) -> Result<String, GeectlError>;
    fn get_with(&self, url: &str, credentials: &Credentials) -> Result<String, GeectlError>;
    /// GET a URL as the designated recovery request after a
    /// resource-specific 401: the proving step whose 2xx
    /// shows the credential still works (the warm listing
    /// after an unfetched binary refuses its download). The
    /// auth breaker admits it past the in-process bound on
    /// consecutive 401s after a proven success — parallel
    /// workers can exhaust that bound before any recovery
    /// request returns — and refuses it like any other
    /// request when the credential is tripped or a recovery
    /// probe was already rejected past the bound (see
    /// `crate::auth_breaker`). The default is a plain
    /// [`HttpClient::get_with`]: fakes that record only
    /// `get_with` keep working. [`UreqClient`] overrides it.
    fn get_with_recovery(
        &self,
        url: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        self.get_with(url, credentials)
    }
    /// GET a URL carrying extra request headers — for JSON APIs, an
    /// identifying `User-Agent` and `Accept: application/json`,
    /// which the shared `get` never sends (it asks for
    /// `application/xml`, the OBS API's answer). Never
    /// authenticated: the JSON APIs are public, so no credentials
    /// travel to them — neither the client's auth seam nor an
    /// explicit one. The default is a plain unauthenticated `get`:
    /// callers that send no extra headers never see it, and fakes
    /// that record only `get` keep working.
    /// [`UreqClient`] overrides it.
    fn get_with_headers(&self, url: &str, headers: &[(&str, &str)]) -> Result<String, GeectlError> {
        let _ = headers;
        self.get_with(url, &Credentials::None)
    }
    /// GET a URL and return the response body transcoded to UTF-8 instead of
    /// failing the call: the transcoding counterpart of
    /// [`HttpClient::get_with`], for bodies that are not machine-read (a build
    /// log), where one bad byte must not fail the whole read.
    fn get_transcoded(&self, url: &str, credentials: &Credentials) -> Result<String, GeectlError> {
        Ok(decode_mixed_utf8(&self.get_bytes(url, credentials)?))
    }
    /// GET a URL and return the raw response bytes. The byte
    /// counterpart of [`HttpClient::get_with`]: same transport guard,
    /// same retry policy, same body cap — but no UTF-8 check, so it
    /// can download a binary (an RPM), and no `Accept` header: the
    /// bytes are a file, not an XML document. The default implementation
    /// refuses: a client that only reads text cannot download
    /// binaries, and a caller that needs bytes gets an honest error
    /// instead of a mojibake string. [`UreqClient`] overrides it.
    fn get_bytes(&self, url: &str, credentials: &Credentials) -> Result<Vec<u8>, GeectlError> {
        let _ = (url, credentials);
        Err(GeectlError::new(
            ErrorKind::InternalError,
            "this HTTP client cannot download binary bodies",
        ))
    }
    /// [`HttpClient::get_bytes`] as the designated recovery
    /// request: the download that completes a recovery the
    /// proving step started (the warmed binary after its
    /// warm listing succeeded), admitted past the auth
    /// breaker's in-process consecutive-401 bound like
    /// [`HttpClient::get_with_recovery`]. Parallel workers'
    /// binary 401s can exhaust that bound between the warm
    /// success and this download; refusing it would fail a
    /// download the warm already recovered. The default is a
    /// plain [`HttpClient::get_bytes`]. [`UreqClient`]
    /// overrides it.
    fn get_bytes_recovery(
        &self,
        url: &str,
        credentials: &Credentials,
    ) -> Result<Vec<u8>, GeectlError> {
        self.get_bytes(url, credentials)
    }
    /// GET a URL and return the raw response bytes, capped at
    /// `max_bytes`: the caller-budget form of
    /// [`HttpClient::get_bytes`]. The cap is enforced during
    /// the read — at most `max_bytes + 1` bytes are pulled —
    /// and a body over it fails with
    /// [`ErrorKind::ContentTooLarge`], so a caller enforcing a
    /// byte budget refuses an oversized body at read time
    /// instead of downloading it whole and discarding it. No
    /// `Range` header is sent and no range or identity proof
    /// is demanded: the cap bounds the body as read, which is
    /// the bound a memory budget needs, and it serves bodies
    /// a range cannot slice (a JSON document carrying encoded
    /// content). The cap must be between 1 and
    /// `MAX_BODY_BYTES`; a larger body belongs to the streamed
    /// read ([`HttpClient::get_to_file_capped`]). The default
    /// implementation refuses, like [`HttpClient::get_bytes`].
    /// [`UreqClient`] overrides it.
    fn get_bytes_capped(
        &self,
        url: &str,
        credentials: &Credentials,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        let _ = (url, credentials, max_bytes);
        Err(GeectlError::new(
            ErrorKind::InternalError,
            "this HTTP client cannot download capped binary bodies",
        ))
    }
    /// [`HttpClient::get_bytes_capped`] as the designated
    /// recovery request, like
    /// [`HttpClient::get_bytes_recovery`]: the capped
    /// completion of a download parallel workers' 401s must
    /// not refuse at the auth breaker's in-process bound. The
    /// default is a plain [`HttpClient::get_bytes_capped`].
    /// [`UreqClient`] overrides it.
    fn get_bytes_capped_recovery(
        &self,
        url: &str,
        credentials: &Credentials,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        self.get_bytes_capped(url, credentials, max_bytes)
    }
    /// GET a URL carrying extra request headers and return the raw
    /// response bytes, capped at `max_bytes`. The byte counterpart
    /// of [`HttpClient::get_with_headers`]: same extra headers, but
    /// no UTF-8 check, and the body is bounded — a body over the
    /// cap fails with [`ErrorKind::ContentTooLarge`] instead of
    /// filling memory. A ranged read upholds the whole-file
    /// contract: a `206` must carry a `Content-Range` covering
    /// the whole file (a confirmed oversize representation is
    /// [`ErrorKind::ContentTooLarge`], a partial one a server
    /// error), a `416` with `Content-Range: bytes */0` is an
    /// empty file, and a `200` is the bounded fallback for a
    /// server that ignored the range. A capped read asks for
    /// identity encoding, so the offsets and the cap refer to
    /// the file bytes. The default implementation refuses: a client that only reads
    /// text cannot download binary bodies, and a caller that needs
    /// capped bytes gets an honest error instead of a mojibake
    /// string. [`UreqClient`] overrides it.
    fn get_bytes_with_headers(
        &self,
        url: &str,
        credentials: &Credentials,
        headers: &[(&str, &str)],
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        let _ = (url, credentials, headers, max_bytes);
        Err(GeectlError::new(
            ErrorKind::InternalError,
            "this HTTP client cannot download capped binary bodies",
        ))
    }
    /// GET a URL and stream the response body to a file, without the
    /// `MAX_BODY_BYTES` cap. The byte-download counterpart of
    /// [`HttpClient::get_bytes`]: same transport guard, same retry
    /// policy, same timeouts, no `Accept` header — but the body is
    /// copied to disk as it arrives instead of buffered in memory,
    /// so a file larger than the cap downloads instead of failing.
    /// The file is created exclusively: an existing file is an
    /// `AlreadyExists` error, not a truncation. A failure mid-stream
    /// leaves a partial file for the caller to delete, unless a
    /// retry follows: a retried attempt deletes the partial file
    /// first, so the next attempt's exclusive create succeeds.
    /// Returns the bytes written. A failure reading the body is a
    /// network error, except a read timeout, which is a timeout
    /// error; a failure writing the file is an internal error. The
    /// default implementation refuses: a client that only reads text
    /// cannot stream downloads. [`UreqClient`] overrides it.
    ///
    /// Mid-stream failures retry like call failures, within the
    /// same [`RETRY_POLICY`] budget: a body read that times out or
    /// drops re-issues the GET from byte zero (restart, not resume —
    /// the backends are not required to answer Range requests) after
    /// deleting the partial file. The per-attempt total deadline
    /// still bounds each attempt. A read timeout surfaces as
    /// `Timeout`, not `NetworkError`, so a stalled transfer is
    /// distinguishable from a severed one; other read failures stay
    /// `NetworkError`. Non-retryable body failures return at once.
    fn get_to_file(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &Path,
    ) -> Result<u64, GeectlError> {
        let _ = (url, credentials, path);
        Err(GeectlError::new(
            ErrorKind::InternalError,
            "this HTTP client cannot stream downloads to disk",
        ))
    }
    /// [`HttpClient::get_to_file`] as the designated
    /// recovery request, like
    /// [`HttpClient::get_bytes_recovery`]: the streamed
    /// completion of a dep download parallel workers' binary
    /// 401s must not refuse at the auth breaker's in-process
    /// bound. The default is a plain
    /// [`HttpClient::get_to_file`]. [`UreqClient`] overrides
    /// it.
    fn get_to_file_recovery(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &Path,
    ) -> Result<u64, GeectlError> {
        self.get_to_file(url, credentials, path)
    }

    /// [`HttpClient::get_to_file`] with a byte cap enforced
    /// during the stream: a body over `max_bytes` fails with
    /// [`ErrorKind::ContentTooLarge`] instead of filling the
    /// disk, whether or not the response declares its length
    /// honestly. A declared `Content-Length` over the cap
    /// fails before the file is created; a body that grows
    /// past the cap fails mid-stream, leaving a partial file
    /// of at most `max_bytes` for the caller to delete. The
    /// cap failure does not retry: the body is over the cap on
    /// every attempt. The default implementation refuses, like
    /// [`HttpClient::get_to_file`]. [`UreqClient`] overrides
    /// it.
    fn get_to_file_capped(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &Path,
        max_bytes: u64,
    ) -> Result<u64, GeectlError> {
        let _ = (url, credentials, path, max_bytes);
        Err(GeectlError::new(
            ErrorKind::InternalError,
            "this HTTP client cannot stream capped downloads to disk",
        ))
    }

    /// [`HttpClient::get_to_file_capped`] as the designated
    /// recovery request, like
    /// [`HttpClient::get_to_file_recovery`]: the capped
    /// streamed completion of a download parallel workers'
    /// 401s must not refuse at the auth breaker's in-process
    /// bound. The default is a plain
    /// [`HttpClient::get_to_file_capped`]. [`UreqClient`]
    /// overrides it.
    fn get_to_file_capped_recovery(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &Path,
        max_bytes: u64,
    ) -> Result<u64, GeectlError> {
        self.get_to_file_capped(url, credentials, path, max_bytes)
    }

    /// GET a URL and return the response body as a streaming
    /// reader, for server-sent event feeds: a single attempt, no
    /// retries, no body cap — the caller reads until the stream
    /// ends or it stops listening. The response must be 2xx with
    /// a `text/event-stream` content type. The open is bounded by
    /// `open_timeout`: a stream that does not answer within it
    /// fails with a timeout, so a stalled feed never holds the
    /// caller past its deadline; the returned reader keeps its
    /// own per-read timeout once the stream is open. The default
    /// implementation refuses: a client that only reads text
    /// cannot stream an event feed. [`UreqClient`] overrides it.
    fn get_event_stream(
        &self,
        url: &str,
        open_timeout: Duration,
    ) -> Result<Box<dyn std::io::BufRead + Send>, GeectlError> {
        let _ = (url, open_timeout);
        Err(GeectlError::new(
            ErrorKind::InternalError,
            "this HTTP client cannot stream an event feed",
        ))
    }

    /// GET a URL and stream the response body to a file, following a
    /// bounded redirect chain: the mirror-download counterpart of
    /// [`HttpClient::get_to_file`]. Unlike `get_to_file` it is
    /// single-shot — no retries, no backoff — and it follows up to
    /// [`MAX_MIRROR_REDIRECTS`] redirects, staying on the same
    /// scheme (see [`resolve_mirror_redirect`]) and never sending
    /// credentials past the first hop, because the caller's
    /// credentials are the mirror's to keep, not the redirect
    /// target's. The body is capped at `max_bytes`: a body over the
    /// cap fails with [`ErrorKind::ContentTooLarge`] instead of
    /// filling the disk, and the caller falls back to its other
    /// source. The file is
    /// created exclusively, like `get_to_file`, and a failure
    /// mid-stream leaves a partial file for the caller to delete.
    /// The default implementation refuses: a client that only reads
    /// text cannot stream downloads. [`UreqClient`] overrides it.
    fn get_to_file_mirror(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &Path,
        max_bytes: u64,
    ) -> Result<u64, GeectlError> {
        let _ = (url, credentials, path, max_bytes);
        Err(GeectlError::new(
            ErrorKind::InternalError,
            "this HTTP client cannot stream mirror downloads to disk",
        ))
    }
    fn post(&self, url: &str, body: &str, credentials: &Credentials)
    -> Result<String, GeectlError>;

    /// POST a JSON body. The body is sent as-is with
    /// `Content-Type: application/json`; the caller builds the JSON.
    /// Unlike GET, POST is never retried: a retried mutation can create
    /// a duplicate, so every non-2xx status (and every transport
    /// failure) is returned immediately. Auth and the transport guard
    /// work exactly as for GET.
    fn post_json(&self, url: &str, body: &str) -> Result<String, GeectlError>;
    /// POST a JSON body with explicit credentials. The `post_json`
    /// counterpart of [`HttpClient::post`]: same single-attempt POST,
    /// same `application/json` body, but the credentials come from
    /// the caller instead of the client's auth seam — so a client
    /// that holds its own credentials (the Gitea client) never
    /// authenticates a mutation as someone else.
    fn post_json_with(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError>;
    /// PUT a JSON body with explicit credentials. The `put`
    /// counterpart of [`HttpClient::post_json_with`]: the same
    /// `application/json` body and the credentials from the caller
    /// instead of the client's auth seam — so a client that holds
    /// its own credentials (the Gitea client) never authenticates
    /// a mutation as someone else. Unlike POST, PUT is retried:
    /// it is idempotent — re-PUTting the same collaborator or team
    /// member stores the same state — so a transient failure
    /// retries like GET.
    fn put_json_with(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError>;
    /// PATCH a JSON body with explicit credentials. The
    /// `post_json_with` counterpart for a partial update: the same
    /// `application/json` body and the credentials from the caller
    /// instead of the client's auth seam — so a client that holds
    /// its own credentials (the Gitea client) never authenticates
    /// a mutation as someone else. Like POST, PATCH is never
    /// retried: a retried mutation can apply twice, so every
    /// non-2xx status (and every transport failure) is returned
    /// immediately.
    fn patch_json_with(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError>;
    fn post_text(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError>;
    /// PUT a body as `application/xml` (a project or package `_meta`
    /// document). Unlike POST, PUT is retried: it is idempotent —
    /// re-PUTting the same `_meta` returns the same 200 — so a
    /// transient failure retries like GET.
    fn put(&self, url: &str, body: &str, credentials: &Credentials) -> Result<String, GeectlError>;
    /// PUT a file body as `application/octet-stream` (a source file in
    /// a package). Retried like `put`: re-PUTting the same file stores
    /// the same bytes, so a transient failure cannot corrupt anything
    /// (a retry records a second revision with identical content).
    /// The server reads the raw body as the file content (see
    /// `SourcePackageController#update_file`); the content type
    /// carries no meaning to it beyond being the file's bytes.
    fn put_file(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError>;
    /// PUT a binary body as `application/octet-stream` (a source file
    /// in a package whose content is not UTF-8 text). The byte
    /// counterpart of [`HttpClient::put_file`]: same transport guard,
    /// same retry policy — but the body is bytes, not a string, so a
    /// binary file (a tarball, an RPM) survives the transfer instead
    /// of failing the UTF-8 check a text body would hit. The default
    /// implementation refuses: a client that only PUTs text cannot
    /// upload binaries, and a caller that needs bytes gets an honest
    /// error instead of a mojibake upload. [`UreqClient`] overrides it.
    fn put_bytes(
        &self,
        url: &str,
        body: &[u8],
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        let _ = (url, body, credentials);
        Err(GeectlError::new(
            ErrorKind::InternalError,
            "this HTTP client cannot upload binary bodies",
        ))
    }
    /// PUT the file at `path` as `application/octet-stream`,
    /// streaming it from disk: the file counterpart of
    /// [`HttpClient::put_bytes`], without buffering the body, so
    /// a file past the in-memory body cap uploads whole. Same
    /// transport guard and retry policy; a retry re-opens the
    /// file and sends it from byte zero, like the streamed
    /// download restarts. The declared `Content-Length` is the
    /// file's length when the attempt opens it, so the caller
    /// must not mutate the file while the upload runs. A file
    /// that cannot be opened, or is not a regular file, refuses
    /// with `InvalidInput` before any request. The default
    /// implementation refuses, like [`HttpClient::put_bytes`].
    /// [`UreqClient`] overrides it.
    fn put_file_path(
        &self,
        url: &str,
        path: &Path,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        let _ = (url, path, credentials);
        Err(GeectlError::new(
            ErrorKind::InternalError,
            "this HTTP client cannot stream uploads from disk",
        ))
    }
    fn delete(&self, url: &str, credentials: &Credentials) -> Result<String, GeectlError>;
    /// DELETE with a JSON body and explicit credentials. The `delete`
    /// counterpart of `post_json_with`: the same `application/json`
    /// body and the credentials from the caller instead of the
    /// client's auth seam — so a client that holds its own Bearer
    /// (the Gitea client) never authenticates a mutation as someone
    /// else. Like `delete` it is never retried: a retried delete
    /// cannot tell a lost response from a delete that never ran.
    fn delete_json_with(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError>;

    /// DELETE with an XML body and explicit credentials: the OBS
    /// staging workflow removes staged and excluded requests by
    /// naming them in an XML document, so the body is part of the
    /// operation, not an annotation. Like `delete` it is never
    /// retried. The default implementation refuses: a client that
    /// cannot send a DELETE body must not silently drop it and
    /// delete something else.
    fn delete_xml_with_body(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        let _ = (url, body, credentials);
        Err(GeectlError::new(
            ErrorKind::InternalError,
            "this HTTP client cannot send a DELETE body",
        ))
    }
}

/// A [`HttpClient`] backed by ureq, with bounded timeouts and the retry
/// policy applied to GET. Auth, when provided, is applied from the
/// [`AuthProvider`] seam — the client never reads credentials itself.
pub struct UreqClient {
    agent: ureq::Agent,
    auth: Option<Box<dyn AuthProvider>>,
    /// Session cookies from Basic- or Signature-authenticated
    /// responses, reused instead of the credential (see
    /// `crate::session_cookie`).
    session_cookies: SessionCookies,
    /// The cross-request 401 circuit breaker (see
    /// `crate::auth_breaker`).
    auth_breaker: AuthBreaker,
    /// Signature challenge realms learned from 401 responses,
    /// per origin and login: a request that knows its realm
    /// signs proactively instead of paying a 401 first.
    signature_realms: std::sync::Mutex<std::collections::HashMap<SessionKey, String>>,
    debug: Debug,
    /// The timeouts this client was built with: the event stream
    /// reuses the connect timeout instead of the default.
    timeout: Timeout,
    /// The proxy this client was built with: the event stream
    /// reuses it instead of re-reading the environment.
    proxy: Option<ureq::Proxy>,
}

/// Read the proxy from the environment, if any: see the
/// module docs for the variable order and `no_proxy` matching.
/// The variables are read through `crate::env`, so a pinned
/// value wins over the process environment under `cfg(test)`.
/// A malformed proxy URI is skipped in favour of the next variable
/// (no proxy only when every set variable is malformed), never
/// failing client construction.
pub(crate) fn proxy_from_env() -> Option<ureq::Proxy> {
    // `NO_PROXY` wins over `no_proxy` when set, even when
    // empty: the first set variable is the list, as in ureq's
    // own environment read.
    let no_proxy = ["NO_PROXY", "no_proxy"]
        .iter()
        .find_map(|name| crate::env::var(name).ok());
    for name in [
        "ALL_PROXY",
        "all_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ] {
        let Ok(value) = crate::env::var(name) else {
            continue;
        };
        let Ok(proxy) = ureq::Proxy::new(&value) else {
            continue;
        };
        if let Some(proxy) = with_no_proxy(proxy, no_proxy.as_deref()) {
            return Some(proxy);
        }
    }
    None
}

/// Rebuild a parsed proxy through the builder from its parsed
/// parts — protocol, host, port, credentials, resolve target —
/// with the given tunnelling and `NO_PROXY` list. `None` when
/// the builder rejects a part the URI parser accepted (an
/// exotic host form): the caller keeps or skips the original
/// rather than panicking on an environment value.
fn rebuild_proxy(
    proxy: &ureq::Proxy,
    force_tunnel: bool,
    no_proxy: Option<&str>,
) -> Option<ureq::Proxy> {
    let host = if proxy.host().contains(':') && !proxy.host().starts_with('[') {
        format!("[{}]", proxy.host())
    } else {
        proxy.host().to_string()
    };
    let mut builder = ureq::Proxy::builder(proxy.protocol())
        .host(&host)
        .port(proxy.port())
        .force_tunnel(force_tunnel)
        .resolve_target(proxy.resolve_target());
    if let Some(username) = proxy.username() {
        builder = builder.username(username);
    }
    if let Some(password) = proxy.password() {
        builder = builder.password(password);
    }
    if let Some(no_proxy) = no_proxy {
        // Each comma-separated entry verbatim: surrounding
        // spaces are not trimmed, matching ureq's environment
        // read.
        for entry in no_proxy.split(',') {
            builder = builder.no_proxy(entry);
        }
    }
    builder.build().ok()
}

/// Attach the `NO_PROXY` list to an environment proxy and force
/// CONNECT tunnelling. Tunnelling is forced for every request:
/// ureq 3.6.1 forwards plain HTTP through HTTP(S) proxies in
/// absolute-form by default, which changes what the proxy
/// sees, who resolves the target, and how proxy errors
/// surface; geectl has always tunnelled with CONNECT, and
/// the recording transport relies on the CONNECT response
/// being consumed by the inner connector. `None` when the
/// rebuild rejects the parsed proxy: the environment read
/// skips it like a malformed proxy URI.
fn with_no_proxy(proxy: ureq::Proxy, no_proxy: Option<&str>) -> Option<ureq::Proxy> {
    rebuild_proxy(&proxy, true, no_proxy)
}

/// Force CONNECT tunnelling on an explicit proxy (see
/// [`with_no_proxy`]) when that loses nothing. A proxy that
/// already tunnels is kept. A plain `Proxy::new` proxy, which
/// cannot set tunnelling at all, always normalises: it is
/// recognised by equality with a plain rebuild, or — for
/// non-canonical URIs the builder never emits (no explicit
/// port, unencoded credential punctuation) — by the rebuild
/// changing the URI. A `Proxy::try_from_env` proxy normalises
/// only when no `NO_PROXY` variable is set, so it cannot be
/// carrying a list the rebuild would drop. Anything else —
/// a caller-built proxy with a `NO_PROXY` list (ureq exposes
/// no accessor for it), or a URI path the rebuild cannot
/// carry — is kept as given.
fn force_tunnel_if_plain(proxy: ureq::Proxy) -> ureq::Proxy {
    if proxy.force_tunnel() {
        return proxy;
    }
    let Some(plain) = rebuild_proxy(&proxy, false, None) else {
        return proxy;
    };
    let path = proxy.uri().path();
    let normalises = plain == proxy
        || (proxy.is_from_env()
            && crate::env::var("NO_PROXY").is_err()
            && crate::env::var("no_proxy").is_err())
        || (!proxy.is_from_env() && plain.uri() != proxy.uri() && (path.is_empty() || path == "/"));
    if normalises {
        rebuild_proxy(&proxy, true, None).unwrap_or(proxy)
    } else {
        proxy
    }
}

/// The shared agent config, from explicit timeouts:
/// automatic redirects always disabled (no configurable
/// bound; the manual, hop-judged redirect loop lives in
/// `crate::bounded_get`), error statuses as responses,
/// no credential forwarding, proxy
/// from the environment. The event stream passes no global
/// deadline and a 90 s per-read timeout: a server-sent event feed
/// idles between events, so the 30 s read / 60 s total defaults
/// would cut it mid-wait. Every agent bounds hostname lookup
/// with `resolve` (the connect timeout, reused): a DNS stall
/// surfaces as a resolve timeout, not only when the global
/// deadline fires. Without a global deadline, the stream agent
/// also bounds its open with `recv_response` (response
/// headers): a slow drip of header bytes must not leave a
/// detached open thread waiting forever. `no_pooling` disables connection pooling:
/// the capped read's recording agent builds one transport per
/// response, so a pooled connection must never be reused — a
/// reused transport would record another response's coding.
#[allow(clippy::too_many_arguments)]
fn agent_config(
    connect: Duration,
    read: Duration,
    total: Option<Duration>,
    proxy: Option<ureq::Proxy>,
    resolve: Option<Duration>,
    recv_response: Option<Duration>,
    no_pooling: bool,
) -> ureq::config::Config {
    let builder = ureq::Agent::config_builder()
        .timeout_connect(Some(connect))
        .timeout_per_read(Some(read))
        .timeout_global(total)
        .timeout_resolve(resolve)
        .timeout_recv_response(recv_response)
        // Redirects never follow here: a redirect would send
        // the request (path, query) to a host geectl never
        // validated, so a 3xx is an error instead (see
        // redirect_error) and the caller retries or reports
        // it. With max_redirects(0) ureq returns the 3xx as
        // Ok(response), so get()/post_json() must refuse it
        // explicitly — reading the body would return the
        // redirect body as a success. (The bounded source
        // download follows redirects by hand in
        // `crate::bounded_get`, judged hop by hop.)
        .max_redirects(0)
        // No `Accept-Encoding` is declared here, so ureq's default
        // applies: the `gzip` feature is enabled for this crate
        // (see `Cargo.toml`), so ureq negotiates gzip and decodes
        // a coded response transparently. That is the existing
        // callers' contract (text, byte, and file reads return
        // decoded bytes). The capped read does not rely on it: it
        // asks for identity per request (see
        // `get_bytes_with_headers`), records the origin's coding
        // on the wire (see `build_recording_agent`), and proves
        // identity itself (see `read_ranged_body`).
        // Error statuses arrive as responses, not errors: the
        // body of a 4xx/5xx carries the real cause (a 403 from a
        // search that exceeded the server's result limit names
        // the limit; a genuine auth failure does not), and the
        // status mapping needs the body to tell them apart.
        // Every call site maps a non-2xx response explicitly, so
        // no error status is ever read as a success.
        .http_status_as_error(false)
        // Never forward the Authorization header on a redirect.
        // The ureq default is already `Never`, but it is set
        // explicitly so a future ureq default change cannot
        // silently start leaking credentials to the redirect
        // target (which may be a different host entirely).
        .redirect_auth_headers(ureq::config::RedirectAuthHeaders::Never)
        // Honour the process proxy environment (see the module
        // docs): without this, ureq connects directly even
        // behind a proxy.
        .proxy(proxy);
    let builder = if no_pooling {
        builder
            .max_idle_connections(0)
            .max_idle_connections_per_host(0)
    } else {
        builder
    };
    builder.build()
}

/// Build an agent from explicit timeouts: the shared config (see
/// [`agent_config`]), on the phase-marking connector and
/// resolver, so connect and resolve failures classify as
/// pre-send by phase (see [`PhaseConnector`]).
fn build_agent(
    connect: Duration,
    read: Duration,
    total: Option<Duration>,
    proxy: Option<ureq::Proxy>,
    resolve: Option<Duration>,
    recv_response: Option<Duration>,
) -> ureq::Agent {
    ureq::Agent::with_parts(
        agent_config(connect, read, total, proxy, resolve, recv_response, false),
        PhaseConnector {
            inner: connector_chain(),
        },
        PhaseResolver {
            inner: DefaultResolver::default(),
        },
    )
}

/// Build the agent for the capped read (`get_bytes_with_headers`):
/// the shared config, plus a recording connector that captures the
/// origin's `Content-Encoding` before ureq's transparent decoding
/// strips it, and no connection pooling — each transport then sees
/// exactly one response, so the recorded coding is unambiguous.
/// Each transport resets the slot on creation, so the recording
/// belongs to the response its transport carries (see
/// `http_recording`): an earlier attempt's recording never reaches
/// the guard.
/// `slot` receives the recording; the caller reads it after the
/// response arrives, before the guard runs.
fn build_recording_agent(
    connect: Duration,
    read: Duration,
    total: Option<Duration>,
    proxy: Option<ureq::Proxy>,
    resolve: Option<Duration>,
    recv_response: Option<Duration>,
    slot: Arc<Mutex<Option<OriginalCoding>>>,
) -> ureq::Agent {
    let config = agent_config(connect, read, total, proxy, resolve, recv_response, true);
    let input_size = config.input_buffer_size();
    let output_size = config.output_buffer_size();
    ureq::Agent::with_parts(
        config,
        PhaseConnector {
            inner: RecordingConnector::new(connector_chain(), slot, input_size, output_size),
        },
        PhaseResolver {
            inner: DefaultResolver::default(),
        },
    )
}

/// A non-2xx response claimed as a value instead of an error:
/// the status and headers in, the value out when the status is
/// one the caller understands (a ranged read's confirmed-empty
/// 416), `None` when it stays an error.
type EmptyOnStatus<'a, T> =
    Option<&'a mut dyn FnMut(u16, &ureq::http::header::HeaderMap) -> Option<T>>;

/// How one attempt authenticated, for session-cookie capture
/// and the 401 retries: by a stored session cookie, by Basic
/// auth, by a signed Signature header, unsigned awaiting a
/// Signature challenge (each carrying the origin+login key),
/// or by anything else (no credentials, a token), which never
/// touches the session store.
enum AppliedAuth {
    Cookie(SessionKey),
    Basic(SessionKey),
    /// Signature credentials: signed proactively with a
    /// learned realm, or sent unsigned so the server's 401
    /// challenge teaches the realm.
    Signature(SessionKey, bool),
    Other,
}

impl AppliedAuth {
    /// The session key a response's cookies belong to: only an
    /// authenticated attempt earns capture. An unsigned
    /// Signature attempt is unauthenticated, so a cookie it
    /// draws is not a proven session.
    fn key(&self) -> Option<&SessionKey> {
        match self {
            AppliedAuth::Cookie(key)
            | AppliedAuth::Basic(key)
            | AppliedAuth::Signature(key, true) => Some(key),
            AppliedAuth::Signature(_, false) | AppliedAuth::Other => None,
        }
    }

    fn used_cookie(&self) -> bool {
        matches!(self, AppliedAuth::Cookie(_))
    }
}

impl UreqClient {
    pub fn new(timeout: Timeout) -> Result<Self, GeectlError> {
        UreqClient::with_auth(timeout, None)
    }

    pub fn with_auth(
        timeout: Timeout,
        auth: Option<Box<dyn AuthProvider>>,
    ) -> Result<Self, GeectlError> {
        UreqClient::with_auth_and_proxy(timeout, auth, proxy_from_env())
    }

    /// Build a client with an explicit proxy (or none). `with_auth`
    /// passes the proxy read from the environment;
    /// callers that need a fixed proxy pass one here, and tests
    /// build one by hand so proxy behaviour is pinned without
    /// mutating process environment variables.
    pub fn with_auth_and_proxy(
        timeout: Timeout,
        auth: Option<Box<dyn AuthProvider>>,
        proxy: Option<ureq::Proxy>,
    ) -> Result<Self, GeectlError> {
        // A manually built Timeout bypasses `Timeout::new`, so validate
        // here too: an invalid timeout would otherwise compile to an
        // immediate deadline at the first request.
        timeout.validate()?;
        let proxy = proxy.map(force_tunnel_if_plain);
        let agent = build_agent(
            timeout.connect,
            timeout.read,
            Some(timeout.total),
            proxy.clone(),
            Some(timeout.connect),
            None,
        );
        Ok(UreqClient {
            agent,
            auth,
            session_cookies: SessionCookies::from_env()?,
            auth_breaker: AuthBreaker::from_env(),
            signature_realms: std::sync::Mutex::new(std::collections::HashMap::new()),
            debug: Debug::disabled(),
            timeout,
            proxy,
        })
    }

    /// The capped read against a caller-owned recording slot:
    /// the agent is built fresh for this call, and the slot
    /// receives the recording the caller reads after the
    /// response arrives, before the guard runs. Tests hold
    /// the slot to observe the recording across attempts —
    /// the reset on the retry's transport creation is only
    /// observable while the call runs (see
    /// `ranged_retry_second_attempt_recording_governs`).
    fn get_bytes_with_headers_on_slot(
        &self,
        url: &str,
        credentials: &Credentials,
        headers: &[(&str, &str)],
        max_bytes: usize,
        slot: Arc<Mutex<Option<OriginalCoding>>>,
    ) -> Result<Vec<u8>, GeectlError> {
        // A capped read asks for identity encoding, ranged or
        // not: a compressed response would make `Content-Range`
        // and the byte cap refer to the encoded bytes, not the
        // file — and the `200` fallback requires identity on the
        // response for either request shape. The encoding is
        // forced, not merely suggested: a caller-provided
        // `Accept-Encoding` is dropped, since the range check in
        // `read_ranged_body` only holds on the identity
        // representation — and the response side verifies it there
        // (an origin that codes the response anyway is refused).
        let mut ranged_headers: Vec<(&str, &str)> = headers.to_vec();
        ranged_headers.retain(|(name, _)| !name.eq_ignore_ascii_case("Accept-Encoding"));
        ranged_headers.push(("Accept-Encoding", "identity"));
        // The capped read runs on a recording agent built fresh for
        // this call: its connector captures the origin's
        // `Content-Encoding` before ureq's transparent decoding
        // strips it, so the guard can tell an ordinary unencoded
        // chunked response from a transparently decoded one. The
        // agent never pools a connection, so the recording is this
        // response's alone; the slot is read after the response
        // arrives, before the guard runs.
        let agent = build_recording_agent(
            self.timeout.connect,
            self.timeout.read,
            Some(self.timeout.total),
            self.proxy.clone(),
            Some(self.timeout.connect),
            None,
            Arc::clone(&slot),
        );
        self.get_with_body_on(
            &agent,
            url,
            credentials,
            None,
            &ranged_headers,
            false,
            false,
            false,
            |resp, _attempt| {
                let original = lock_coding_slot(&slot).clone();
                read_ranged_body(resp, max_bytes, original.as_ref())
            },
            Some(
                &mut |status: u16, response_headers: &ureq::http::header::HeaderMap| {
                    // A range-aware server answers an empty file with
                    // 416 and `Content-Range: bytes */0`: the file
                    // exists and is empty, not an invalid range. Any
                    // other 416 stays an error (see `status_action`).
                    if status != 416 {
                        return None;
                    }
                    // The range must be a single unambiguous field:
                    // a second Content-Range can describe a
                    // different range than the first, so a
                    // duplicated field confirms nothing.
                    let empty = single_header(response_headers, "content-range")
                        .and_then(|value| value.to_str().ok())
                        .and_then(parse_content_range)
                        .is_some_and(|(range, total)| range.is_none() && total == 0);
                    empty.then(Vec::new)
                },
            ),
            ERROR_BODY_DIAGNOSTIC_CAP,
        )
    }

    /// Attach the debug sink: HTTP attempts, retries, and endpoint
    /// selection are reported on the channel when it is on. The
    /// default is off, so the existing constructors are unaffected.
    pub fn with_debug(mut self, debug: Debug) -> Self {
        self.debug = debug;
        self
    }

    /// The session cookie for a request to `url` as `username`,
    /// with its origin+login key: `Some((key, Some(cookie)))`
    /// sends the cookie, `Some((key, None))` authenticates with
    /// the credential and captures the response's cookies, and
    /// `None` is a URL that names no origin, which keeps plain
    /// credential auth and captures nothing.
    fn session_cookie_for(
        &self,
        url: &str,
        username: &str,
    ) -> Result<Option<(SessionKey, Option<String>)>, GeectlError> {
        url::Url::parse(url)
            .ok()
            .and_then(|parsed| {
                let key = SessionKey::for_request(&parsed, username)?;
                match self.session_cookies.cookie_header(&key, &parsed) {
                    Ok(cookie) => Some(Ok((key, cookie))),
                    Err(e) => Some(Err(e)),
                }
            })
            .transpose()
    }

    /// Apply `credentials` to a request for `url`, reporting
    /// how it authenticated (see [`AppliedAuth`]). A Basic or
    /// Signature request with a stored session cookie for its
    /// origin and login sends the cookie instead of the
    /// `Authorization` header. A Signature request signs
    /// proactively when the origin's challenge realm is known,
    /// and goes unsigned when it is not: the server's 401
    /// challenge teaches the realm and the executor retries
    /// signed (see `learn_signature_challenge`).
    fn apply_auth<B>(
        &self,
        request: ureq::RequestBuilder<B>,
        url: &str,
        credentials: &Credentials,
    ) -> Result<(ureq::RequestBuilder<B>, AppliedAuth), GeectlError> {
        match credentials {
            Credentials::None => Ok((request, AppliedAuth::Other)),
            Credentials::Basic { username, password } => {
                let (username, password) = validate_basic(username, password.expose())?;
                let key = self.session_cookie_for(url, &username)?;
                if let Some((key, Some(cookie))) = key {
                    return Ok((request.header("Cookie", cookie), AppliedAuth::Cookie(key)));
                }
                let token = format!("{username}:{}", password.expose());
                use base64::Engine;
                let encoded = base64::engine::general_purpose::STANDARD.encode(token.as_bytes());
                let applied = match key {
                    Some((key, None)) => AppliedAuth::Basic(key),
                    _ => AppliedAuth::Other,
                };
                Ok((
                    request.header("Authorization", format!("Basic {encoded}")),
                    applied,
                ))
            }
            Credentials::Bearer { token } => {
                let token = validate_bearer_token(token.expose())?;
                Ok((
                    request.header("Authorization", format!("Bearer {}", token.expose())),
                    AppliedAuth::Other,
                ))
            }
            Credentials::Signature { username, key } => {
                let username = validate_signature_username(username)?;
                let Some((session_key, cookie)) = self.session_cookie_for(url, &username)? else {
                    // The realm cache and the session store are
                    // keyed by origin and login; a URL naming no
                    // origin cannot carry Signature auth.
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "OBS SSH signature auth needs an http(s) API URL naming an origin",
                    ));
                };
                if let Some(cookie) = cookie {
                    return Ok((
                        request.header("Cookie", cookie),
                        AppliedAuth::Cookie(session_key),
                    ));
                }
                let realm = self
                    .signature_realms
                    .lock()
                    .expect("signature realm lock")
                    .get(&session_key)
                    .cloned();
                match realm {
                    Some(realm) => {
                        let header = signature_auth::authorization_header(&username, key, &realm)?;
                        Ok((
                            request.header("Authorization", header),
                            AppliedAuth::Signature(session_key, true),
                        ))
                    }
                    None => Ok((request, AppliedAuth::Signature(session_key, false))),
                }
            }
            Credentials::SshKey { .. } => Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                "HTTP accepts SSH Signature credentials (preferred; for api.opensuse.org register the public key in SUSE ID at id.suse.com), Basic credentials as a fallback only, and Bearer only on instances supporting it (api.opensuse.org rejects Bearer for OBS); a git SSH key alone cannot authenticate it",
            )),
        }
    }

    /// Learn the Signature challenge realm from a 401 response:
    /// when the attempt carried Signature credentials and the
    /// response offers a signable challenge, remember the realm
    /// for the origin and login and report true, so the
    /// executor retries the request signed. Any other 401
    /// reports false and stands as the authentication failure.
    fn learn_signature_challenge(
        &self,
        applied: &AppliedAuth,
        headers: &ureq::http::HeaderMap,
    ) -> bool {
        let AppliedAuth::Signature(key, _) = applied else {
            return false;
        };
        let Some(realm) = signature_auth::signature_challenge_realm(headers) else {
            return false;
        };
        self.signature_realms
            .lock()
            .expect("signature realm lock")
            .insert(key.clone(), realm);
        true
    }

    /// Record a response's session cookies for the login the
    /// request authenticated as. Only a 2xx response to a
    /// credentialed attempt earns capture: any other status
    /// proves no authenticated session — an expired session
    /// can answer with a login redirect or a 403 carrying an
    /// anonymous cookie, and a 400, 404, 429, or 5xx can carry
    /// one too — and storing it would suppress credential auth
    /// on every later request with no 401 to drop it. An
    /// unsigned Signature attempt presented no credential at
    /// all, so even its anonymous 2xx records nothing (see
    /// [`AppliedAuth::key`]).
    fn record_session_cookies(
        &self,
        applied: &AppliedAuth,
        url: &str,
        resp: &ureq::http::Response<ureq::Body>,
    ) {
        if !resp.status().is_success() {
            return;
        }
        let Some(key) = applied.key() else {
            return;
        };
        if let Ok(parsed) = url::Url::parse(url) {
            self.session_cookies
                .store_response(key, &parsed, resp.headers());
        }
    }

    /// The refusal for an unsigned Signature attempt that drew
    /// no signable challenge: the credential was never
    /// presented, so a definitive answer — a 401 without a
    /// Signature challenge, or a success served anonymously —
    /// cannot be the authenticated view the caller asked for.
    /// Fail closed instead of silently serving the anonymous
    /// view, as a Basic credential never falls back to
    /// anonymous. A throttling or transient answer is not
    /// definitive: a 429 on any method, and a 408 or 5xx on a
    /// read, keep the normal status handling (retry with its
    /// `Retry-After`, or the `RateLimited` / transient error
    /// with the signal attached), because the credential has
    /// not been presented yet and the backoff signal must not
    /// be lost before it is. A mutation answered with a
    /// success applied anonymously, and one answered with an
    /// ambiguous failure (408, 5xx) may have applied: both
    /// carry the may-have-applied signal and are not replayed,
    /// so recovery probes instead of assuming nothing
    /// happened. A definitive refusal proves nothing applied.
    fn signature_challenge_refusal(
        applied: &AppliedAuth,
        method: &str,
        status: u16,
        url: &str,
    ) -> Option<GeectlError> {
        if !matches!(applied, AppliedAuth::Signature(_, false)) {
            return None;
        }
        // Throttling refused the attempt before it ran, on
        // every method; a transient failure on a read applied
        // nothing either. Both keep the normal handling.
        if status == 429 || (method == "GET" && (status == 408 || (500..600).contains(&status))) {
            return None;
        }
        let err = GeectlError::new(
            ErrorKind::AuthFailed,
            format!(
                "{} returned {status} without a Signature challenge; the SSH key credential was not presented",
                sanitize_url_for_error(url)
            ),
        )
        .with_status(status);
        let may_have_applied = matches!(method, "PUT" | "POST" | "PATCH" | "DELETE")
            && ((200..300).contains(&status) || status == 408 || (500..600).contains(&status));
        Some(if may_have_applied {
            err.with_may_have_applied()
        } else {
            err
        })
    }

    /// Drop the session cookie a 401 just refused, so the
    /// retry carries the credential itself.
    fn drop_session_cookie(&self, applied: &AppliedAuth) {
        if let AppliedAuth::Cookie(key) = applied {
            self.session_cookies.drop_key(key);
        }
    }

    /// Consult the auth breaker before a credentialed
    /// request is sent: a tripped credential is refused
    /// locally, with nothing reaching the wire. Returns the
    /// admission the outcome is recorded under, or `None`
    /// when the request carries no credential to protect. A
    /// recovery request is admitted past the in-process
    /// consecutive-401 bound (see
    /// [`HttpClient::get_with_recovery`]).
    fn breaker_check(
        &self,
        url: &str,
        credentials: &Credentials,
        recovery: bool,
    ) -> Result<Option<BreakerAdmission>, GeectlError> {
        let Some(key) = BreakerKey::for_request(url, credentials)? else {
            return Ok(None);
        };
        let admission = if recovery {
            self.auth_breaker.check_recovery(key)?
        } else {
            self.auth_breaker.check(key)?
        };
        Ok(Some(admission))
    }

    /// Record a response outcome with the auth breaker. A
    /// session-cookie 401 records nothing: the credential was
    /// not presented, so the refusal is the cookie's failure
    /// and the credential retry decides. A session-cookie 2xx
    /// proves the session for this login, so it marks the
    /// credential proven: a binary that then refuses both
    /// the cookie and the credential retry must not trip the
    /// breaker before the warm listing can run. The unsigned
    /// first attempt of a Signature credential records
    /// nothing for the same reason as a cookie 401: its 401
    /// is the challenge, and the signed retry decides. A
    /// signed attempt answered with a fresh challenge records
    /// nothing either: callers consume the challenge and
    /// retry before recording, so only the final rejection
    /// counts — a realm rotation is not a credential refusal,
    /// and a non-401 retry outcome must not leave a trip the
    /// challenge recorded behind.
    fn breaker_record(
        &self,
        admission: Option<&BreakerAdmission>,
        applied: &AppliedAuth,
        status: u16,
    ) {
        let Some(admission) = admission else {
            return;
        };
        if matches!(applied, AppliedAuth::Signature(_, false)) {
            return;
        }
        if applied.used_cookie() {
            if (200..300).contains(&status) {
                self.auth_breaker.record_session_success(&admission.key);
            }
            return;
        }
        self.auth_breaker.record_admission(admission, status);
    }

    /// One byte GET, ordinary or designated recovery, whole or
    /// caller-capped: the shared body of
    /// [`HttpClient::get_bytes`],
    /// [`HttpClient::get_bytes_recovery`],
    /// [`HttpClient::get_bytes_capped`], and
    /// [`HttpClient::get_bytes_capped_recovery`]. A caller cap
    /// refuses over-cap with [`ErrorKind::ContentTooLarge`];
    /// the transport cap refuses with `ServerError`, like
    /// every whole-body read.
    fn get_bytes_inner(
        &self,
        url: &str,
        credentials: &Credentials,
        recovery: bool,
        max_bytes: Option<usize>,
    ) -> Result<Vec<u8>, GeectlError> {
        self.get_with_body(
            url,
            credentials,
            None,
            &[],
            false,
            false,
            recovery,
            |resp, _attempt| match max_bytes {
                Some(max_bytes) => read_body_bytes_capped_at(
                    resp.into_body().into_reader(),
                    max_bytes,
                    ErrorKind::ContentTooLarge,
                ),
                None => read_body_bytes_capped(resp.into_body().into_reader()),
            },
            None,
            // A capped read bounds its error diagnosis too:
            // the caller budget is not honoured by buffering a
            // transport-sized error body to name a failure.
            if max_bytes.is_some() {
                ERROR_BODY_DIAGNOSTIC_CAP
            } else {
                MAX_BODY_BYTES
            },
        )
    }

    /// One streamed GET, ordinary, designated recovery, or
    /// capped: the shared body of [`HttpClient::get_to_file`],
    /// [`HttpClient::get_to_file_recovery`], and
    /// [`HttpClient::get_to_file_capped`]. A cap is enforced
    /// during the stream, like the mirror download's: a
    /// declared length over the cap fails before the file is
    /// created, and a body growing past it fails mid-stream
    /// with the partial file bounded by the cap.
    fn get_to_file_inner(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &Path,
        recovery: bool,
        max_bytes: Option<u64>,
    ) -> Result<u64, GeectlError> {
        self.get_with_body(
            url,
            credentials,
            None,
            &[],
            false,
            true,
            recovery,
            |resp, attempt| {
                if let Some(max_bytes) = max_bytes
                    && let Some(content_length) = resp
                        .headers()
                        .get("content-length")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<u64>().ok())
                    && content_length > max_bytes
                {
                    return Err(GeectlError::new(
                        ErrorKind::ContentTooLarge,
                        format!(
                            "download of {} exceeds the {max_bytes}-byte cap (Content-Length: {content_length})",
                            sanitize_url_for_error(url),
                        ),
                    ));
                }
                let mut file = std::fs::File::options()
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .map_err(|e| download_io_error(DownloadIoPhase::Create, path, &e))?;
                // Copy in a loop, not `io::copy`: a read failure is the
                // network, a write failure is the disk, and the two must
                // not share one error kind.
                let mut reader = resp.into_body().into_reader();
                let mut buf = [0u8; 65536];
                let mut bytes: u64 = 0;
                loop {
                    // `io::copy` retries `Interrupted` reads internally;
                    // the manual loop must do the same, or a transient
                    // EINTR fails the whole download.
                    let n = match reader.read(&mut buf) {
                        Ok(n) => n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            // A read timeout is a timeout, not a network
                            // error: a stalled transfer must be
                            // distinguishable from a severed one. The
                            // error retries either way (see
                            // `get_with_body`), but the kind decides what
                            // the caller sees when the budget runs out
                            // (see `download_io_error`).
                            // A retry follows, so the partial file goes
                            // first: the next attempt creates it
                            // exclusively, and a stale partial would
                            // read as a name collision instead. On the
                            // final attempt the partial stays, as the
                            // trait documents — the caller deletes it.
                            // If the delete fails the retry cannot
                            // proceed, so the read error is reported at
                            // once instead of being masked behind the
                            // collision the next attempt would hit.
                            if attempt < RETRY_POLICY.max_retries
                                && std::fs::remove_file(path).is_err()
                            {
                                return Err(download_io_error(DownloadIoPhase::Read, path, &e));
                            }
                            return Err(download_io_error(DownloadIoPhase::Read, path, &e));
                        }
                    };
                    if n == 0 {
                        break;
                    }
                    if let Some(max_bytes) = max_bytes
                        && stream_chunk_exceeds_cap(bytes, n, max_bytes)
                    {
                        // The chunk that crosses the cap is not
                        // written: the partial file stays bounded
                        // by the cap however large the body is.
                        // `ContentTooLarge` is not a retryable
                        // body error, so the over-cap body is not
                        // downloaded again.
                        return Err(GeectlError::new(
                            ErrorKind::ContentTooLarge,
                            format!(
                                "download of {} exceeds the {max_bytes}-byte cap",
                                sanitize_url_for_error(url),
                            ),
                        ));
                    }
                    file.write_all(&buf[..n])
                        .map_err(|e| download_io_error(DownloadIoPhase::Write, path, &e))?;
                    bytes += n as u64;
                }
                file.sync_all()
                    .map_err(|e| download_io_error(DownloadIoPhase::Sync, path, &e))?;
                Ok(bytes)
            },
            None,
            // A capped stream bounds its error diagnosis too,
            // like the capped byte read.
            if max_bytes.is_some() {
                ERROR_BODY_DIAGNOSTIC_CAP
            } else {
                MAX_BODY_BYTES
            },
        )
    }

    /// One text GET, ordinary or designated recovery: the
    /// shared body of [`HttpClient::get_with`] and
    /// [`HttpClient::get_with_recovery`] on the production
    /// client.
    fn get_text(
        &self,
        url: &str,
        credentials: &Credentials,
        recovery: bool,
    ) -> Result<String, GeectlError> {
        // The endpoint selection for this read: public or
        // authenticated, reported once per call, not per attempt.
        self.debug_endpoint(url, credentials);
        self.get_with_body(
            url,
            credentials,
            Some("application/xml"),
            &[],
            true,
            false,
            recovery,
            |resp, _attempt| {
                let text = self.read_response_body(resp.into_body().into_reader(), "GET", url)?;
                self.debug_body("response", "GET", url, &text);
                Ok(text)
            },
            None,
            MAX_BODY_BYTES,
        )
    }

    /// The retry executor, counted: one `http_errors` increment
    /// when the call returns an error (see [`crate::metrics`]).
    /// Attempts and retries record inside the loop, where the send
    /// actually happens.
    #[allow(clippy::too_many_arguments)]
    fn execute_with_retries<T>(
        &self,
        method: &str,
        url: &str,
        credentials: &Credentials,
        emit_debug_attempts: bool,
        retry_timeouts: bool,
        recovery: bool,
        io_error_kind: ErrorKind,
        retry_body_error: impl Fn(&GeectlError) -> bool,
        make_request: impl FnMut() -> Result<
            (
                Result<ureq::http::Response<ureq::Body>, ureq::Error>,
                AppliedAuth,
            ),
            GeectlError,
        >,
        read_body: impl FnMut(ureq::http::Response<ureq::Body>, u32) -> Result<T, GeectlError>,
        empty_on_status: EmptyOnStatus<'_, T>,
        error_body_cap: usize,
    ) -> Result<T, GeectlError> {
        let result = self.execute_with_retries_inner(
            method,
            url,
            credentials,
            emit_debug_attempts,
            retry_timeouts,
            recovery,
            io_error_kind,
            retry_body_error,
            make_request,
            read_body,
            empty_on_status,
            error_body_cap,
        );
        if result.is_err() {
            metrics::global().record_http_error();
        }
        result
    }

    /// One attempt executor for retryable methods (GET, PUT):
    /// the retry loop both methods share, parameterized by what
    /// differs between them. `make_request` builds and sends one
    /// attempt — a fresh request per attempt, the builder is
    /// consumed by the send — returning the send outcome, or a
    /// setup failure (authentication) that fails at once, without
    /// retry. `read_body` reads the response of a successful
    /// attempt — the whole response, not just its body, so a
    /// reader that must validate the response (a ranged read
    /// checking `Content-Range`) can see the status and headers;
    /// `retry_body_error` decides whether a body-read
    /// failure retries (a transport failure on a download) or
    /// fails at once (a response that never decoded).
    /// `io_error_kind` is the kind a lost response carries: a
    /// network error for a read, a server error for a PUT, whose
    /// probe settles it. `retry_timeouts` selects whether a
    /// timed-out attempt retries: a download restarts from
    /// scratch, an in-memory read does not — the attempt already
    /// consumed the timeout budget. `emit_debug_attempts` selects
    /// the debug channel's per-attempt lines: text reads emit
    /// them, binary downloads do not. `empty_on_status` claims a
    /// non-2xx response as a value instead of an error — a ranged
    /// read's confirmed-empty 416 — and `None` maps every non-2xx
    /// status to an error as before. `error_body_cap` bounds the
    /// error-body read on the non-2xx path: an error body is only
    /// ever inspected for a short diagnosis, so a caller with a
    /// small body cap does not buffer the shared transport limit
    /// to learn a status.
    #[allow(clippy::too_many_arguments)]
    fn execute_with_retries_inner<T>(
        &self,
        method: &str,
        url: &str,
        credentials: &Credentials,
        emit_debug_attempts: bool,
        retry_timeouts: bool,
        recovery: bool,
        io_error_kind: ErrorKind,
        retry_body_error: impl Fn(&GeectlError) -> bool,
        mut make_request: impl FnMut() -> Result<
            (
                Result<ureq::http::Response<ureq::Body>, ureq::Error>,
                AppliedAuth,
            ),
            GeectlError,
        >,
        mut read_body: impl FnMut(ureq::http::Response<ureq::Body>, u32) -> Result<T, GeectlError>,
        mut empty_on_status: EmptyOnStatus<'_, T>,
        error_body_cap: usize,
    ) -> Result<T, GeectlError> {
        // Credentials never travel over cleartext http, except to a
        // loopback host (see require_credentials_transport).
        require_credentials_transport(url, credentials)?;
        let breaker_admission = self.breaker_check(url, credentials, recovery)?;
        let mut last_error: Option<GeectlError>;
        let mut last_desc: String;
        // Whether an earlier attempt already failed ambiguously (a
        // lost response: a timeout, a 5xx, or a socket error after
        // connect): the mutation may have applied, and the final
        // error carries that uncertainty even when it is itself a
        // definitive refusal — a final 429 must not hide the
        // earlier ambiguous PUT failure.
        let mut earlier_ambiguous = false;
        // Sent attempts so far: a pre-send failure records no
        // request, so the first sent attempt is never a retry
        // even when an earlier attempt failed before sending.
        let mut sent_attempts = 0u32;
        let mut attempt = 0u32;
        // The one credential retry after a session cookie is
        // refused with 401, and the one signed retry after a
        // Signature challenge: neither consumes the transient
        // retry budget, and each happens at most once per call
        // — a second 401 is the credential's own failure.
        let mut cookie_retry_used = false;
        let mut signature_retry_used = false;
        loop {
            // The wait before the next attempt, when a transient
            // status named one (`Retry-After` floor); `None`
            // falls back to the policy backoff at the sleep.
            let mut pending_delay: Option<Duration> = None;
            let started = std::time::Instant::now();
            let (result, applied) = make_request()?;
            // Count the attempt if it was sent (and the retry,
            // past the first sent attempt). A setup failure above
            // returns before this point, and a pre-send failure
            // records nothing: no attempt reached the wire.
            if record_attempt_if_sent(&result, sent_attempts > 0) {
                sent_attempts += 1;
            }
            match result {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    self.record_session_cookies(&applied, url, &resp);
                    if status == 401 && applied.used_cookie() {
                        // Drop the refused cookie even when the
                        // one credential retry is already spent
                        // (a cookie re-set by a transient failure
                        // can be refused again in the same
                        // call): the next call must not pay
                        // another 401 for it.
                        self.drop_session_cookie(&applied);
                        if !cookie_retry_used {
                            cookie_retry_used = true;
                            if emit_debug_attempts {
                                self.debug_attempt(
                                    method,
                                    url,
                                    "401 (session cookie dropped)",
                                    started.elapsed(),
                                    attempt + 1,
                                    None,
                                );
                            }
                            continue;
                        }
                    }
                    if status == 401
                        && !signature_retry_used
                        && self.learn_signature_challenge(&applied, resp.headers())
                    {
                        signature_retry_used = true;
                        if emit_debug_attempts {
                            self.debug_attempt(
                                method,
                                url,
                                "401 (signature challenge)",
                                started.elapsed(),
                                attempt + 1,
                                None,
                            );
                        }
                        continue;
                    }
                    self.breaker_record(breaker_admission.as_ref(), &applied, status);
                    if let Some(refusal) =
                        Self::signature_challenge_refusal(&applied, method, status, url)
                    {
                        if emit_debug_attempts {
                            self.debug_attempt(
                                method,
                                url,
                                &status.to_string(),
                                started.elapsed(),
                                attempt + 1,
                                None,
                            );
                        }
                        return Err(flag_mutation_uncertainty(
                            refusal,
                            earlier_ambiguous,
                            method,
                        ));
                    }
                    if resp.status().is_redirection() {
                        let location = resp.headers().get("location").and_then(|v| v.to_str().ok());
                        if emit_debug_attempts {
                            self.debug_attempt(
                                method,
                                url,
                                &status.to_string(),
                                started.elapsed(),
                                attempt + 1,
                                None,
                            );
                        }
                        return Err(flag_mutation_uncertainty(
                            redirect_error(status, location),
                            earlier_ambiguous,
                            method,
                        ));
                    }
                    if resp.status().is_success() {
                        if emit_debug_attempts {
                            self.debug_attempt(
                                method,
                                url,
                                &status.to_string(),
                                started.elapsed(),
                                attempt + 1,
                                None,
                            );
                        }
                        // The body is read inside the retry loop, not
                        // after it: a read that drops mid-body retries
                        // like a failed call, within the same budget —
                        // a severed transfer retried, so it never
                        // failed outright. A read that times out
                        // returns at once on an in-memory read: the
                        // read already consumed the timeout budget,
                        // and retrying it multiplies the documented
                        // total into a multi-minute stall. A
                        // download retries it instead (see
                        // `retry_timeouts`). Only a transport failure
                        // retries unconditionally.
                        match read_body(resp, attempt) {
                            Ok(body) => return Ok(body),
                            Err(e) if retry_body_error(&e) => {
                                if e.kind() == ErrorKind::Timeout {
                                    earlier_ambiguous = true;
                                }
                                if emit_debug_attempts {
                                    let backoff = RETRY_POLICY.backoff_for(attempt);
                                    self.debug_attempt(
                                        method,
                                        url,
                                        if e.kind() == ErrorKind::Timeout {
                                            "timeout"
                                        } else {
                                            "network error"
                                        },
                                        started.elapsed(),
                                        attempt + 1,
                                        Some((backoff, "body read failed")),
                                    );
                                }
                                last_desc = if e.kind() == ErrorKind::Timeout {
                                    "timeout".to_string()
                                } else {
                                    "network error".to_string()
                                };
                                last_error = Some(e);
                            }
                            Err(e) => {
                                // The 2xx already arrived: for a PUT
                                // the server applied the mutation and
                                // only the confirmation body was lost,
                                // so the failure itself is ambiguous —
                                // the signal rides regardless of any
                                // earlier attempt. The helper gates on
                                // PUT, so reads keep their plain error.
                                return Err(flag_mutation_uncertainty(e, true, method));
                            }
                        }
                    } else {
                        // A non-2xx status arrives as a response (see
                        // http_status_as_error(false) in with_auth): map
                        // it with its body. The error body is read once,
                        // outside the retry loop: a transient status
                        // retries the whole request, not the error-body
                        // read. A caller that claims a status as a
                        // value (see `empty_on_status`) is answered
                        // before the error body is read at all.
                        if let Some(claim) = empty_on_status.as_deref_mut()
                            && let Some(value) = claim(status, resp.headers())
                        {
                            return Ok(value);
                        }
                        let retry_after = parse_retry_after(resp.headers());
                        let body =
                            read_error_body_capped(resp.into_body().into_reader(), error_body_cap);
                        let safe_url = sanitize_url_for_error(url);
                        match status_action_with_body(status, &safe_url, &body) {
                            StatusAction::Return(err) => {
                                if emit_debug_attempts {
                                    self.debug_attempt(
                                        method,
                                        url,
                                        &status.to_string(),
                                        started.elapsed(),
                                        attempt + 1,
                                        None,
                                    );
                                }
                                return Err(flag_mutation_uncertainty(
                                    err.with_retry_after_signal(retry_after),
                                    earlier_ambiguous,
                                    method,
                                ));
                            }
                            StatusAction::Retry(err) => {
                                if matches!(err.kind(), ErrorKind::Timeout | ErrorKind::ServerError)
                                {
                                    earlier_ambiguous = true;
                                }
                                // A 429 without a usable
                                // `Retry-After` (or any status
                                // whose named wait exceeds the
                                // cap) does not retry: return
                                // the error now instead of
                                // hammering a throttling server
                                // on blind backoff.
                                let Some(delay) = retry_delay(status, retry_after, attempt) else {
                                    if emit_debug_attempts {
                                        self.debug_attempt(
                                            method,
                                            url,
                                            &retry_outcome(
                                                status,
                                                status_summary(&body).as_deref(),
                                            ),
                                            started.elapsed(),
                                            attempt + 1,
                                            None,
                                        );
                                    }
                                    return Err(flag_mutation_uncertainty(
                                        err.with_retry_after_signal(retry_after),
                                        earlier_ambiguous,
                                        method,
                                    ));
                                };
                                pending_delay = Some(delay);
                                let outcome =
                                    retry_outcome(status, status_summary(&body).as_deref());
                                if emit_debug_attempts {
                                    let backoff = delay;
                                    self.debug_attempt(
                                        method,
                                        url,
                                        &outcome,
                                        started.elapsed(),
                                        attempt + 1,
                                        Some((backoff, &format!("transient status {status}"))),
                                    );
                                }
                                last_desc = outcome;
                                last_error = Some(err.with_retry_after_signal(retry_after));
                            }
                        }
                    }
                }
                Err(e) => {
                    // One classification for every send failure
                    // (see `classify_send_error`): TLS failures
                    // and deterministic pre-send refusals return
                    // at once — retrying a failed handshake, an
                    // untrusted certificate, or a request that
                    // cannot be sent cannot succeed, and would
                    // hammer a server that already refused us. A
                    // timeout is terminal where the caller does
                    // not retry timeouts: the attempt already
                    // consumed the timeout budget, and retrying
                    // it multiplies the documented total into a
                    // multi-minute stall. A download retries it
                    // instead (a stalled transfer restarts from
                    // scratch), and so does a PUT, which repeats
                    // safely because it is idempotent (see
                    // `retry_timeouts`). Only a failure that
                    // reached the wire flags a mutation as
                    // possibly applied.
                    let classified = classify_send_error(&e, io_error_kind, url);
                    if classified.ambiguous {
                        earlier_ambiguous = true;
                    }
                    let err = GeectlError::new(classified.kind, classified.message);
                    let immediate = match classified.retry {
                        SendRetry::Immediate => true,
                        SendRetry::TimeoutPolicy => !retry_timeouts,
                        SendRetry::Retry => false,
                    };
                    if immediate {
                        if emit_debug_attempts {
                            self.debug_attempt(
                                method,
                                url,
                                classified.label,
                                started.elapsed(),
                                attempt + 1,
                                None,
                            );
                        }
                        return Err(flag_mutation_uncertainty(err, earlier_ambiguous, method));
                    }
                    if emit_debug_attempts {
                        let backoff = RETRY_POLICY.backoff_for(attempt);
                        self.debug_attempt(
                            method,
                            url,
                            classified.label,
                            started.elapsed(),
                            attempt + 1,
                            Some((backoff, classified.label)),
                        );
                    }
                    last_desc = classified.label.to_string();
                    last_error = Some(err);
                }
            }
            // Only idempotent methods retry. This function only ever
            // issues retryable methods, so the gate is a
            // debug_assert: it documents the policy and fails a debug
            // build if the method ever changes, without dead code in
            // release. A future method must gate on its real method.
            debug_assert!(
                is_retryable_method(method),
                "{method} must stay retryable; a new method needs its own gate"
            );
            if attempt >= RETRY_POLICY.max_retries {
                break;
            }
            std::thread::sleep(pending_delay.unwrap_or_else(|| RETRY_POLICY.backoff_for(attempt)));
            attempt += 1;
        }
        if emit_debug_attempts && last_error.is_some() {
            self.debug_exhausted(method, url, sent_attempts, &last_desc);
        }
        Err(flag_mutation_uncertainty(
            last_error.unwrap_or_else(|| {
                GeectlError::new(
                    ErrorKind::InternalError,
                    format!("{method} failed without an error"),
                )
            }),
            earlier_ambiguous,
            method,
        ))
    }

    /// The single-attempt executor, counted: one `http_errors`
    /// increment when the call returns an error (see
    /// [`crate::metrics`]).
    fn single_attempt(
        &self,
        method: &str,
        non_retryable_reason: &str,
        url: &str,
        credentials: &Credentials,
        send: impl FnMut() -> Result<
            (
                Result<ureq::http::Response<ureq::Body>, ureq::Error>,
                AppliedAuth,
            ),
            GeectlError,
        >,
    ) -> Result<String, GeectlError> {
        let result =
            self.single_attempt_inner(method, non_retryable_reason, url, credentials, send);
        if result.is_err() {
            metrics::global().record_http_error();
        }
        result
    }

    /// One attempt of a non-retryable mutation (POST, PATCH,
    /// DELETE): the single-attempt executor the three mutations
    /// share. `send` builds and sends the one attempt — the
    /// request is built inside it, so the transport check and the
    /// non-retryable gate run before any authentication is
    /// resolved, as they did when each mutation built its own
    /// request. A transient failure (429, 5xx) is returned as an
    /// error immediately, not retried: a Retry action is returned
    /// as the error. A redirect is refused, like GET: automatic
    /// redirects are disabled, so a 3xx is an error, not a body.
    fn single_attempt_inner(
        &self,
        method: &str,
        non_retryable_reason: &str,
        url: &str,
        credentials: &Credentials,
        mut send: impl FnMut() -> Result<
            (
                Result<ureq::http::Response<ureq::Body>, ureq::Error>,
                AppliedAuth,
            ),
            GeectlError,
        >,
    ) -> Result<String, GeectlError> {
        require_credentials_transport(url, credentials)?;
        let breaker_admission = self.breaker_check(url, credentials, false)?;
        debug_assert!(
            !is_retryable_method(method),
            "{method} must stay non-retryable; {non_retryable_reason}"
        );
        // A single attempt: the method is never retried. The
        // exceptions are authentication refusals — a session
        // cookie refused with 401, and a Signature challenge:
        // the mutation was refused before it ran, so
        // re-issuing once with the credential cannot duplicate
        // it.
        let mut cookie_retry_used = false;
        let mut signature_retry_used = false;
        loop {
            let started = std::time::Instant::now();
            let (result, applied) = send()?;
            // Count the attempt if it was sent. A setup failure above
            // returns before this point, and a pre-send failure
            // records no request.
            record_attempt_if_sent(&result, false);
            match result {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    self.record_session_cookies(&applied, url, &resp);
                    if status == 401 && applied.used_cookie() {
                        // Drop even when the retry is spent, as
                        // in the retry executor.
                        self.drop_session_cookie(&applied);
                        if !cookie_retry_used {
                            cookie_retry_used = true;
                            self.debug_single_attempt(
                                method,
                                url,
                                "401 (session cookie dropped)",
                                started.elapsed(),
                            );
                            continue;
                        }
                    }
                    if status == 401
                        && !signature_retry_used
                        && self.learn_signature_challenge(&applied, resp.headers())
                    {
                        signature_retry_used = true;
                        self.debug_single_attempt(
                            method,
                            url,
                            "401 (signature challenge)",
                            started.elapsed(),
                        );
                        continue;
                    }
                    self.breaker_record(breaker_admission.as_ref(), &applied, status);
                    if let Some(refusal) =
                        Self::signature_challenge_refusal(&applied, method, status, url)
                    {
                        self.debug_single_attempt(
                            method,
                            url,
                            &status.to_string(),
                            started.elapsed(),
                        );
                        return Err(refusal);
                    }
                    if resp.status().is_redirection() {
                        let location = resp.headers().get("location").and_then(|v| v.to_str().ok());
                        self.debug_single_attempt(
                            method,
                            url,
                            &status.to_string(),
                            started.elapsed(),
                        );
                        return Err(redirect_error(status, location));
                    }
                    // Attempt line first (see read_response_body).
                    self.debug_single_attempt(method, url, &status.to_string(), started.elapsed());
                    if !resp.status().is_success() {
                        // A non-2xx status arrives as a response (see
                        // http_status_as_error(false) in with_auth): map
                        // it with its body.
                        let retry_after = parse_retry_after(resp.headers());
                        let body = read_error_body(resp.into_body().into_reader());
                        let safe_url = sanitize_url_for_error(url);
                        // No retry: a Retry action is returned as the
                        // error, immediately, carrying any named
                        // `Retry-After` wait for a caller with its
                        // own retry cadence.
                        return match status_action_with_body(status, &safe_url, &body) {
                            StatusAction::Return(err) | StatusAction::Retry(err) => {
                                Err(err.with_retry_after_signal(retry_after))
                            }
                        };
                    }
                    let body =
                        self.read_response_body(resp.into_body().into_reader(), method, url)?;
                    self.debug_body("response", method, url, &body);
                    return Ok(body);
                }
                Err(e) => {
                    let classified = classify_send_error(&e, ErrorKind::NetworkError, url);
                    self.debug_single_attempt(method, url, classified.label, started.elapsed());
                    return Err(GeectlError::new(classified.kind, classified.message));
                }
            }
        }
    }

    /// One GET, retried: the retry loop shared by `get_with` (text)
    /// and `get_bytes` (raw bytes). Only the body reader differs:
    /// text goes through the UTF-8 check, bytes do not. `accept` is
    /// the `Accept` header to send, if any: text reads ask for
    /// `application/xml` (a dual-routed path would otherwise serve the
    /// WebUI HTML page), a binary download sends none — the bytes are
    /// a file, not an XML document. `extra_headers` are sent as
    /// given, after `Accept`: a JSON fetch identifies itself there
    /// (`User-Agent`) and asks for JSON (`Accept`), overriding the
    /// XML default by passing `None` for `accept`. `read_body` is
    /// `FnMut`: the body is read once per attempt — a mid-stream
    /// failure retries it on the next attempt, within the same
    /// budget — so a closure that consumes its captures does not
    /// fit. The second argument is the attempt index (0-based): a
    /// closure that owns a file uses it to tell a retried attempt,
    /// which must clean up after the failed one, from the final
    /// attempt, which must leave the partial file for the caller.
    /// A redirect is refused, like POST: automatic redirects are
    /// disabled, so a 3xx is an error, not a body.
    ///
    /// `emit_debug_attempts` selects the debug channel's per-attempt
    /// lines: text reads emit them, binary downloads do not. The debug
    /// change instrumented text reads only, so a byte download stays
    /// silent even though it shares this loop.
    ///
    /// `retry_timeouts` selects whether a timed-out attempt retries:
    /// a download retries it, an in-memory read does not — the
    /// attempt already consumed the timeout budget, and retrying
    /// it multiplies the documented total into a multi-minute
    /// stall.
    // Eleven parameters: the loop is shared by every GET shape, and
    // the timeout-retry and recovery flags are deliberate per-caller
    // policy knobs, not parameters to bundle away. The agent is a parameter so
    // the capped read can run on its recording agent; every other
    // caller passes the client's own. The last two are the ranged
    // read's: `empty_on_status` and `error_body_cap` (see
    // [`Self::execute_with_retries`]); other callers pass `None`
    // and `MAX_BODY_BYTES`.
    #[allow(clippy::too_many_arguments)]
    fn get_with_body_on<T>(
        &self,
        agent: &ureq::Agent,
        url: &str,
        credentials: &Credentials,
        accept: Option<&str>,
        extra_headers: &[(&str, &str)],
        emit_debug_attempts: bool,
        retry_timeouts: bool,
        recovery: bool,
        read_body: impl FnMut(ureq::http::Response<ureq::Body>, u32) -> Result<T, GeectlError>,
        empty_on_status: EmptyOnStatus<'_, T>,
        error_body_cap: usize,
    ) -> Result<T, GeectlError> {
        self.execute_with_retries(
            "GET",
            url,
            credentials,
            emit_debug_attempts,
            retry_timeouts,
            recovery,
            ErrorKind::NetworkError,
            |e| is_retryable_body_error(e, retry_timeouts),
            || {
                // Ask for XML when the caller wants it: the deployment
                // serves the WebUI HTML page for a path that exists in
                // both the API and WebUI route sets (the owner search
                // proved it) unless the request asks for XML. A binary
                // download sends no `Accept` header (see `get_bytes`).
                let (mut request, applied) = self.apply_auth(agent.get(url), url, credentials)?;
                if let Some(accept) = accept {
                    request = request.header("Accept", accept);
                }
                for (name, value) in extra_headers {
                    request = request.header(*name, *value);
                }
                Ok((request.call(), applied))
            },
            read_body,
            empty_on_status,
            error_body_cap,
        )
    }

    /// The same GET shape on the client's own agent.
    #[allow(clippy::too_many_arguments)]
    fn get_with_body<T>(
        &self,
        url: &str,
        credentials: &Credentials,
        accept: Option<&str>,
        extra_headers: &[(&str, &str)],
        emit_debug_attempts: bool,
        retry_timeouts: bool,
        recovery: bool,
        read_body: impl FnMut(ureq::http::Response<ureq::Body>, u32) -> Result<T, GeectlError>,
        empty_on_status: EmptyOnStatus<'_, T>,
        error_body_cap: usize,
    ) -> Result<T, GeectlError> {
        self.get_with_body_on(
            &self.agent,
            url,
            credentials,
            accept,
            extra_headers,
            emit_debug_attempts,
            retry_timeouts,
            recovery,
            read_body,
            empty_on_status,
            error_body_cap,
        )
    }

    /// One mirror download attempt: a single GET with no retries,
    /// no backoff. A 3xx reports its `Location` for the caller to
    /// follow (see `get_to_file_mirror`); a 2xx streams the body to
    /// `path`, capped at `max_bytes`; any other status maps like a
    /// GET status, returned at once. The file is created
    /// exclusively, like `get_to_file`, and a failure mid-stream
    /// leaves a partial file for the caller to delete. A
    /// `Content-Length` over the cap fails before the file is
    /// created; a body that grows past the cap fails mid-stream.
    /// No `Accept` header: the bytes are a file, not an XML
    /// document. A sent hop counts in `http_requests`; the
    /// `http_errors` increment for a failed chain lives at the
    /// `get_to_file_mirror` boundary, once per call, so a chain
    /// error after a successful hop counts too.
    fn mirror_attempt(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &Path,
        max_bytes: u64,
    ) -> Result<MirrorHop, GeectlError> {
        // Credentials never travel over cleartext http, except to a
        // loopback host. The mirror call passes none in production,
        // and `get_to_file_mirror` strips them after the first hop
        // anyway — the guard still runs per hop, so a credentialed
        // first hop over plain http fails here instead of leaking.
        require_credentials_transport(url, credentials)?;
        let breaker_admission = self.breaker_check(url, credentials, false)?;
        // A session cookie refused with 401 drops and the hop
        // retries once with the credential, and a Signature
        // challenge is answered once signed, like every other
        // path. Later hops carry no credentials (the caller
        // strips them), so no cookie travels to a redirect
        // target.
        let mut cookie_retry_used = false;
        let mut signature_retry_used = false;
        loop {
            let (request, applied) = self.apply_auth(self.agent.get(url), url, credentials)?;
            let result = request.call();
            // Count the hop if it was sent: the guard and
            // authentication above already passed, and a pre-send
            // failure records no request.
            record_attempt_if_sent(&result, false);
            match result {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    self.record_session_cookies(&applied, url, &resp);
                    if status == 401 && applied.used_cookie() {
                        self.drop_session_cookie(&applied);
                        if !cookie_retry_used {
                            cookie_retry_used = true;
                            continue;
                        }
                    }
                    if status == 401
                        && !signature_retry_used
                        && self.learn_signature_challenge(&applied, resp.headers())
                    {
                        signature_retry_used = true;
                        continue;
                    }
                    self.breaker_record(breaker_admission.as_ref(), &applied, status);
                    if let Some(refusal) =
                        Self::signature_challenge_refusal(&applied, "GET", status, url)
                    {
                        return Err(refusal);
                    }
                    if resp.status().is_redirection() {
                        let Some(location) =
                            resp.headers().get("location").and_then(|v| v.to_str().ok())
                        else {
                            return Err(GeectlError::new(
                                ErrorKind::ServerError,
                                format!(
                                    "mirror at {} redirected without a Location header",
                                    sanitize_url_for_error(url),
                                ),
                            )
                            .with_status(status));
                        };
                        return Ok(MirrorHop::Redirect(location.to_string()));
                    }
                    if !resp.status().is_success() {
                        let retry_after = parse_retry_after(resp.headers());
                        // The mirror stream is a capped read, so its
                        // error diagnosis is bounded like the other
                        // capped paths: a hostile mirror's error
                        // body is inspected for a short diagnosis,
                        // never buffered to the transport limit.
                        let body = read_error_body_capped(
                            resp.into_body().into_reader(),
                            ERROR_BODY_DIAGNOSTIC_CAP,
                        );
                        let safe_url = sanitize_url_for_error(url);
                        return match status_action_with_body(status, &safe_url, &body) {
                            StatusAction::Return(err) | StatusAction::Retry(err) => {
                                Err(err.with_retry_after_signal(retry_after))
                            }
                        };
                    }
                    if let Some(content_length) = resp
                        .headers()
                        .get("content-length")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<u64>().ok())
                        && content_length > max_bytes
                    {
                        return Err(GeectlError::new(
                            ErrorKind::ContentTooLarge,
                            format!(
                                "mirror download of {} exceeds the {max_bytes}-byte cap (Content-Length: {content_length})",
                                sanitize_url_for_error(url),
                            ),
                        ));
                    }
                    let mut file = std::fs::File::options()
                        .write(true)
                        .create_new(true)
                        .open(path)
                        .map_err(|e| download_io_error(DownloadIoPhase::Create, path, &e))?;
                    // Copy in a loop, not `io::copy`: a read failure is
                    // the network, a write failure is the disk, and the
                    // two must not share one error kind — the same loop
                    // as `get_to_file`, plus the size cap: a body that
                    // grows past the cap fails mid-stream, leaving a
                    // partial file for the caller to delete.
                    let mut reader = resp.into_body().into_reader();
                    let mut buf = [0u8; 65536];
                    let mut bytes: u64 = 0;
                    loop {
                        let n = match reader.read(&mut buf) {
                            Ok(n) => n,
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) => {
                                return Err(download_io_error(DownloadIoPhase::Read, path, &e));
                            }
                        };
                        if n == 0 {
                            break;
                        }
                        if stream_chunk_exceeds_cap(bytes, n, max_bytes) {
                            return Err(GeectlError::new(
                                ErrorKind::ContentTooLarge,
                                format!(
                                    "mirror download of {} exceeds the {max_bytes}-byte cap",
                                    sanitize_url_for_error(url),
                                ),
                            ));
                        }
                        file.write_all(&buf[..n])
                            .map_err(|e| download_io_error(DownloadIoPhase::Write, path, &e))?;
                        bytes += n as u64;
                    }
                    file.sync_all()
                        .map_err(|e| download_io_error(DownloadIoPhase::Sync, path, &e))?;
                    return Ok(MirrorHop::Downloaded(bytes));
                }
                Err(e) => {
                    let classified = classify_send_error(&e, ErrorKind::NetworkError, url);
                    return Err(GeectlError::new(classified.kind, classified.message));
                }
            }
        }
    }

    /// Emit one HTTP attempt line for a retried method: method,
    /// path, status or error kind, duration, attempt against the
    /// retry budget. On a retryable failure `retry` carries the
    /// backoff and the reason. Nothing is formatted when the channel
    /// is off.
    fn debug_attempt(
        &self,
        method: &str,
        url: &str,
        outcome: &str,
        duration: Duration,
        attempt: u32,
        retry: Option<(Duration, &str)>,
    ) {
        if !self.debug.enabled() {
            return;
        }
        let total = RETRY_POLICY.max_retries + 1;
        let path = url_path(url);
        // The last attempt has no retry after it, so its line must
        // not promise one: a caller that computed a backoff for a
        // failed final attempt still reports a plain attempt line.
        let retry = retry.filter(|_| attempt < total);
        match retry {
            Some((backoff, reason)) => self.debug.emit(&format!(
                "http: {method} {path} -> {outcome} in {duration:?} (attempt {attempt}/{total}, retry in {backoff:?}: {reason})"
            )),
            None => self.debug.emit(&format!(
                "http: {method} {path} -> {outcome} in {duration:?} (attempt {attempt}/{total})"
            )),
        }
    }

    /// Emit one attempt line for a method that never retries
    /// (POST, DELETE): a single attempt, so the budget is 1 of 1.
    /// Nothing is formatted when the channel is off.
    fn debug_single_attempt(&self, method: &str, url: &str, outcome: &str, duration: Duration) {
        if !self.debug.enabled() {
            return;
        }
        let path = url_path(url);
        self.debug.emit(&format!(
            "http: {method} {path} -> {outcome} in {duration:?} (attempt 1/1)"
        ));
    }

    /// Emit the exhaustion line after the retry budget runs out.
    fn debug_exhausted(&self, method: &str, url: &str, attempts: u32, last: &str) {
        if !self.debug.enabled() {
            return;
        }
        let path = url_path(url);
        self.debug.emit(&format!(
            "http: {method} {path} failed after {attempts} attempts (last: {last})"
        ));
    }

    /// Emit a request or response body line, behind `--debug-body`
    /// only. The body is capped and redacted by
    /// [`crate::debug::format_body_preview`]; headers are never
    /// printed.
    fn debug_body(&self, direction: &str, method: &str, url: &str, body: &str) {
        if !self.debug.bodies_enabled() {
            return;
        }
        let path = url_path(url);
        let preview = crate::debug::format_body_preview(body);
        self.debug.emit(&format!(
            "http: {method} {path} {direction} body ({} bytes): {preview}",
            body.len()
        ));
    }

    /// Emit the binary marker for a response body that failed UTF-8
    /// decoding, behind `--debug-body` only. The caller still
    /// returns the exact `ServerError` for the undecodable body, so
    /// the marker is the only difference: the transcript shows the
    /// body was binary rather than absent.
    fn debug_binary_body(&self, method: &str, url: &str, len: usize) {
        if !self.debug.bodies_enabled() {
            return;
        }
        let path = url_path(url);
        self.debug.emit(&format!(
            "http: {method} {path} response body ({len} bytes): <binary body, {len} bytes>"
        ));
    }

    /// Read a response body for a `method` request to `url`. On
    /// success the caller still emits the `response body` line (after
    /// the attempt line). A body that is not valid UTF-8
    /// still errors (`ServerError`, same message);
    /// the binary marker line is emitted behind `--debug-body` only,
    /// so a non-UTF-8 response is visible in the transcript instead
    /// of vanishing at the `?`. The caller emits the attempt line
    /// before calling this: on a read error the marker is the only
    /// body line, and it must follow its attempt line rather than
    /// standing alone. The cap, the error kind, and the message are
    /// unchanged.
    fn read_response_body(
        &self,
        reader: impl Read,
        method: &str,
        url: &str,
    ) -> Result<String, GeectlError> {
        let bytes = read_body_bytes_capped(reader)?;
        match String::from_utf8(bytes) {
            Ok(body) => Ok(body),
            Err(e) => {
                let len = e.as_bytes().len();
                self.debug_binary_body(method, url, len);
                Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!("response body is not valid UTF-8: {e}"),
                ))
            }
        }
    }

    /// Emit the endpoint-selection decision for a read: which route
    /// the request takes, and whether it carries credentials. The
    /// route is the first path segment (`/public/source` for public
    /// reads, `/source` or `/request` otherwise); a git SSH key
    /// never authenticates HTTP, so it reports no selection.
    fn debug_endpoint(&self, url: &str, credentials: &Credentials) {
        if !self.debug.enabled() {
            return;
        }
        let auth = match credentials {
            Credentials::None => "no credentials",
            Credentials::Basic { .. }
            | Credentials::Bearer { .. }
            | Credentials::Signature { .. } => "authenticated",
            Credentials::SshKey { .. } => return,
        };
        let path = url_path(url);
        let mut segments = path.split('/').filter(|s| !s.is_empty());
        let route = match (segments.next(), segments.next()) {
            (Some("public"), Some(second)) => format!("/public/{second}"),
            (Some(first), _) => format!("/{first}"),
            _ => "/".to_string(),
        };
        self.debug
            .emit(&format!("decision: read via {route} ({auth})"));
    }

    /// One POST attempt with the given content type. POST is never
    /// retried: a retried mutation can create a duplicate (e.g. a
    /// second submit request). A transient failure (429, 5xx) is
    /// returned as an error immediately, not retried. This is a
    /// single attempt, end to end. A redirect is refused, like GET:
    /// automatic redirects are disabled, so a 3xx is an error, not a body.
    fn post_with_content_type(
        &self,
        url: &str,
        body: &str,
        content_type: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        self.single_attempt(
            "POST",
            "a retried mutation can duplicate",
            url,
            credentials,
            || {
                // Ask for XML, the same defence as GET: the owner search proved
                // a dual-routed path serves the WebUI HTML page unless the request
                // asks for XML. Mutations ask for XML too, as a preventive
                // measure.
                let request = self
                    .agent
                    .post(url)
                    .header("Content-Type", content_type)
                    .header("Accept", "application/xml");
                let (request, applied) = self.apply_auth(request, url, credentials)?;
                // A single attempt: POST is never retried.
                self.debug_body("request", "POST", url, body);
                Ok((request.send(body), applied))
            },
        )
    }

    /// One PATCH attempt with the given content type. PATCH is never
    /// retried, like POST: a retried partial update can apply twice
    /// (e.g. a second close of an already-closed pull request).
    /// A transient failure (429, 5xx) is returned as an error
    /// immediately, not retried. This is a single attempt, end to
    /// end. A redirect is refused, like POST: automatic redirects
    /// are disabled, so a 3xx is an error, not a body.
    fn patch_with_content_type(
        &self,
        url: &str,
        body: &str,
        content_type: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        self.single_attempt(
            "PATCH",
            "a retried mutation can apply twice",
            url,
            credentials,
            || {
                // Ask for XML, the same defence as POST: a dual-routed path
                // serves the WebUI HTML page unless the request asks for XML.
                let request = self
                    .agent
                    .patch(url)
                    .header("Content-Type", content_type)
                    .header("Accept", "application/xml");
                let (request, applied) = self.apply_auth(request, url, credentials)?;
                // A single attempt: PATCH is never retried.
                self.debug_body("request", "PATCH", url, body);
                Ok((request.send(body), applied))
            },
        )
    }

    fn put_with_content_type_body(
        &self,
        url: &str,
        body: &[u8],
        content_type: &str,
        credentials: &Credentials,
        debug_request_body: impl Fn(&Self),
    ) -> Result<String, GeectlError> {
        // PUT is idempotent (re-PUTting the same `_meta` returns the
        // same 200; re-PUTting the same file stores the same bytes),
        // so a transient failure retries like GET. A lost response
        // cannot leave a half-applied document behind — the `_meta`
        // document and the file content are both applied atomically
        // — so unlike DELETE there is no 404 ambiguity on retry. A
        // file retry records a second revision with identical
        // content; the bytes on the server are the same either way.
        //
        // The loop is shared by the text and byte callers
        // (`put_with_content_type` / `put_bytes_with_content_type`):
        // the body is always bytes — a text body arrives as
        // `body.as_bytes()` — and the caller supplies the per-attempt
        // debug line for the request body, because the loop never
        // looks at the body: a text preview, or a byte-count marker
        // for binary. The response is always text (a revision
        // document), so the response handling is shared unchanged.
        self.execute_with_retries(
            "PUT",
            url,
            credentials,
            true,  // emit_debug_attempts: PUT always emits attempt lines
            true,  // retry_timeouts: PUT always retries a timeout
            false, // recovery: a PUT is never the proving step
            // A socket error after connect means the request
            // was sent and the outcome is unknown — the PUT may
            // have applied while its response was lost. It
            // carries the signal via a server error, and the
            // probe settles it. A connect-phase io error
            // (refused, unreachable) never sent the request and
            // does not flag the outcome ambiguous.
            ErrorKind::ServerError,
            |_| false, // a body-read failure never retries: the read is terminal
            || {
                // Ask for XML, the same defence as GET: the owner search proved
                // a dual-routed path serves the WebUI HTML page unless the request
                // asks for XML. Mutations ask for XML too, as a preventive
                // measure.
                let request = self
                    .agent
                    .put(url)
                    .header("Content-Type", content_type)
                    .header("Accept", "application/xml");
                let (request, applied) = self.apply_auth(request, url, credentials)?;
                debug_request_body(self);
                Ok((request.send(body), applied))
            },
            |resp, _attempt| {
                let body = self.read_response_body(resp.into_body().into_reader(), "PUT", url)?;
                self.debug_body("response", "PUT", url, &body);
                Ok(body)
            },
            None,
            MAX_BODY_BYTES,
        )
    }

    /// PUT a text body with an explicit content type: the text caller
    /// of the shared retry loop. The request body gets its preview
    /// in the `--debug-body` channel, like every text mutation.
    fn put_with_content_type(
        &self,
        url: &str,
        body: &str,
        content_type: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        self.put_with_content_type_body(url, body.as_bytes(), content_type, credentials, |this| {
            this.debug_body("request", "PUT", url, body);
        })
    }

    /// PUT a binary body with an explicit content type: the byte
    /// caller of the shared retry loop. The request body is never
    /// dumped to the `--debug-body` channel — it is not text, and a
    /// preview would be mojibake at best; the channel records the
    /// byte count only. The response is still text (a revision
    /// document), so its preview is shared with the text caller.
    fn put_bytes_with_content_type(
        &self,
        url: &str,
        body: &[u8],
        content_type: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        self.put_with_content_type_body(url, body, content_type, credentials, |this| {
            if this.debug.bodies_enabled() {
                this.debug.emit(&format!(
                    "http: PUT {} request body ({} bytes): <binary, not shown>",
                    url_path(url),
                    body.len()
                ));
            }
        })
    }

    /// PUT the file at `path` with an explicit content type,
    /// streaming it from disk: the file caller of the retry
    /// loop, beside `put_bytes_with_content_type`. The file is
    /// validated before the loop — a missing or non-regular
    /// file refuses before any request — and re-opened per
    /// attempt, so a retry sends the whole file again. The
    /// `Content-Length` header carries the opened file's
    /// length: ureq respects a caller-set length and writes
    /// the reader raw instead of chunking it, which is the
    /// framing the OBS file PUT has always carried.
    fn put_path_with_content_type(
        &self,
        url: &str,
        path: &Path,
        content_type: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        let open_upload_file = |path: &Path| -> Result<std::fs::File, GeectlError> {
            let file = std::fs::File::open(path).map_err(|e| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("cannot read {}: {e}", path.display()),
                )
            })?;
            let metadata = file.metadata().map_err(|e| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("cannot read {}: {e}", path.display()),
                )
            })?;
            if !metadata.is_file() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("cannot read {}: not a regular file", path.display()),
                ));
            }
            Ok(file)
        };
        // Validate before the retry loop: an unreadable file
        // must not cost an authenticated request, and the
        // per-attempt re-open below then only fails if the
        // file vanished mid-upload.
        drop(open_upload_file(path)?);
        self.execute_with_retries(
            "PUT",
            url,
            credentials,
            true,
            true,
            false,
            ErrorKind::ServerError,
            |_| false,
            || {
                let file = open_upload_file(path)?;
                let len = file
                    .metadata()
                    .map(|metadata| metadata.len())
                    .map_err(|e| {
                        GeectlError::new(
                            ErrorKind::InvalidInput,
                            format!("cannot read {}: {e}", path.display()),
                        )
                    })?;
                let request = self
                    .agent
                    .put(url)
                    .header("Content-Type", content_type)
                    .header("Content-Length", &len.to_string())
                    .header("Accept", "application/xml");
                let (request, applied) = self.apply_auth(request, url, credentials)?;
                if self.debug.bodies_enabled() {
                    self.debug.emit(&format!(
                        "http: PUT {} request body ({len} bytes): <binary, not shown>",
                        url_path(url)
                    ));
                }
                Ok((
                    request.send(ureq::SendBody::from_owned_reader(file)),
                    applied,
                ))
            },
            |resp, _attempt| {
                let body = self.read_response_body(resp.into_body().into_reader(), "PUT", url)?;
                self.debug_body("response", "PUT", url, &body);
                Ok(body)
            },
            None,
            MAX_BODY_BYTES,
        )
    }

    fn delete_inner(
        &self,
        url: &str,
        body: Option<(&str, &str)>,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // A timeout means "unknown, check the server state",
        // never a false failure. The caller re-issues the delete
        // itself once it has checked.
        self.single_attempt(
            "DELETE",
            "a retried delete cannot tell a lost response from a delete that never ran",
            url,
            credentials,
            || {
                // Ask for XML, the same defence as GET: the owner search proved
                // a dual-routed path serves the WebUI HTML page unless the request
                // asks for XML. Mutations ask for XML too, as a preventive
                // measure.
                let mut request = self.agent.delete(url).header("Accept", "application/xml");
                if let Some((_, content_type)) = body {
                    request = request.header("Content-Type", content_type);
                }
                let (request, applied) = self.apply_auth(request, url, credentials)?;
                // A single attempt: DELETE is never retried.
                Ok((
                    match body {
                        Some((body, _)) => {
                            self.debug_body("request", "DELETE", url, body);
                            // ureq types DELETE as bodyless, so a body-carrying
                            // DELETE goes through force_send_body, its escape hatch
                            // for exactly this shape.
                            request.force_send_body().send(body)
                        }
                        None => request.call(),
                    },
                    applied,
                ))
            },
        )
    }
}

/// Split a URL into (scheme, authority, path): the authority is
/// the part between `://` and the first `/` (or the end). None when
/// the URL has no scheme separator — a relative reference, not a
/// URL this helper can classify.
fn split_url(url: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let authority_end = rest.find('/').unwrap_or(rest.len());
    Some((scheme, &rest[..authority_end], &rest[authority_end..]))
}

/// The host of a URL's authority: a bracketed IPv6 host without its
/// brackets, or the part before the first `:` (the port). Empty when
/// the authority names no host (an unbracketed IPv6 literal, or an
/// authority that is only a port).
fn url_authority_host(authority: &str) -> &str {
    if let Some(bracketed) = authority.strip_prefix('[') {
        return match bracketed.split_once(']') {
            Some((inside, rest)) if rest.is_empty() || rest.starts_with(':') => inside,
            _ => "",
        };
    }
    authority.split(':').next().unwrap_or("")
}

/// True when a mirror host is public: not empty, not `localhost` or
/// a `.localhost` name (either with a trailing dot), and not a
/// literal loopback, link-local, private, or unspecified IP. An
/// IPv4-mapped IPv6 address is classified by the address it maps
/// to: `::ffff:10.0.0.1` is private. A numeric host the strict IP
/// parser rejects is refused, because the system resolver still
/// reads legacy forms (`127.1`, `2130706433`, `0x7f.0.0.1`) as
/// addresses. DNS names are taken at face value: a name that
/// resolves to a private address is not caught here.
fn mirror_host_is_public(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty()
        || host.eq_ignore_ascii_case("localhost")
        || host.to_ascii_lowercase().ends_with(".localhost")
    {
        return false;
    }
    let Ok(ip) = host.parse::<std::net::IpAddr>() else {
        // Address spellings: no DNS top-level label starts with a digit,
        // and a `:` only survives in an unparsed bracketed IPv6 host.
        let last_label = host.rsplit('.').next().unwrap_or(host);
        return !host.contains(':') && !last_label.starts_with(|c: char| c.is_ascii_digit());
    };
    // An IPv4-mapped address answers as the address it maps
    // to; the v6 arms below would otherwise miss it.
    let ip = match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(v6),
        },
        v4 => v4,
    };
    let non_public = match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_link_local() || v4.is_private() || v4.is_unspecified()
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
                || v6.is_unspecified()
        }
    };
    !non_public
}

/// True when a URL is a usable published-repo mirror base: `https`
/// only (the scheme is lowercased first, so `HTTPS://` counts), no
/// userinfo, no query, no fragment, and a host that is not
/// loopback, link-local, private, or unspecified (an IPv4-mapped
/// address is classified by the address it maps to). A mirror URL comes from the
/// buildinfo the OBS server sent, so a project's `<path url>` can
/// point anywhere — without this check geectl would issue requests
/// to loopback or internal addresses from the developer's machine,
/// and a plain-`http` mirror would let an on-path attacker
/// substitute the package. DNS names are taken at face value: only
/// literal IP hosts are classified, a name that resolves to a
/// private address is not caught here.
pub(crate) fn valid_mirror_url(url: &str) -> bool {
    let url = url.trim();
    if url.is_empty()
        || url
            .chars()
            .any(|c| c.is_ascii_whitespace() || c.is_control())
    {
        return false;
    }
    let Some((scheme, authority, _)) = split_url(url) else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    if url.contains('?') || url.contains('#') {
        return false;
    }
    if authority.contains('@') {
        return false;
    }
    mirror_host_is_public(url_authority_host(authority))
}

/// Resolve one mirror redirect `Location` against the URL that
/// produced it. An absolute target must keep the current scheme —
/// a mirror base is `https`-only, so in production this is
/// `https` to `https`; the loop never downgrades to `http` and
/// never upgrades either — with no userinfo, query, or fragment,
/// a non-empty host, and a host that is public like a mirror base
/// (see `valid_mirror_url`) or the host the chain is already on:
/// a redirect to a loopback, link-local, or private host is
/// refused, so the chain cannot step off the public host the
/// starting URL was validated on. A relative target resolves
/// against the
/// current URL (an absolute path against the authority, a bare
/// name against the current directory). None when the target
/// breaks any of those rules: the redirect is refused and the
/// caller falls back. A protocol-relative target (`//host/path`)
/// names a new host without a scheme to check, so it is refused
/// too.
pub(crate) fn resolve_mirror_redirect(current: &str, location: &str) -> Option<String> {
    let location = location.trim();
    if location.is_empty()
        || location
            .chars()
            .any(|c| c.is_ascii_whitespace() || c.is_control())
        || location.starts_with("//")
    {
        return None;
    }
    let (scheme, authority, path) = split_url(current)?;
    if let Some((loc_scheme, loc_rest)) = location.split_once("://") {
        if !loc_scheme.eq_ignore_ascii_case(scheme) {
            return None;
        }
        if loc_rest.contains('?') || loc_rest.contains('#') {
            return None;
        }
        let authority_end = loc_rest.find('/').unwrap_or(loc_rest.len());
        let loc_authority = &loc_rest[..authority_end];
        if loc_authority.contains('@') || loc_authority.is_empty() {
            return None;
        }
        // The target host is re-validated like a mirror base: a
        // mirror that redirects to a loopback, link-local, or
        // private host would otherwise bypass the SSRF guard the
        // starting URL passed. A target on the host the chain is
        // already on is allowed as-is — the local test servers
        // redirect across ports on 127.0.0.1, and the chain never
        // leaves the host it started on.
        let loc_host = url_authority_host(loc_authority);
        if !mirror_host_is_public(loc_host)
            && !loc_host.eq_ignore_ascii_case(url_authority_host(authority))
        {
            return None;
        }
        return Some(location.to_string());
    }
    if location.starts_with('/') {
        return Some(format!("{scheme}://{authority}{location}"));
    }
    let dir = match path.rfind('/') {
        Some(index) => &path[..=index],
        None => "/",
    };
    Some(format!("{scheme}://{authority}{dir}{location}"))
}

/// One mirror attempt: the body landed in the file, or the server
/// redirected elsewhere.
pub(crate) enum MirrorHop {
    Downloaded(u64),
    Redirect(String),
}

/// Follow a mirror redirect chain: call `attempt` on the starting
/// URL, and on a redirect resolve the target (see
/// [`resolve_mirror_redirect`]) and try again, up to
/// [`MAX_MIRROR_REDIRECTS`] redirects. An attempt error ends the
/// chain at once — mirror attempts are single-shot, there is no
/// retry budget to spend — and a chain past the limit is a mirror
/// failure, not a build failure: the caller falls back to its
/// other source.
pub(crate) fn follow_mirror_redirects(
    start_url: &str,
    mut attempt: impl FnMut(&str) -> Result<MirrorHop, GeectlError>,
) -> Result<u64, GeectlError> {
    let mut current = start_url.to_string();
    let mut redirects = 0usize;
    loop {
        match attempt(&current)? {
            MirrorHop::Downloaded(bytes) => return Ok(bytes),
            MirrorHop::Redirect(location) => {
                if redirects >= MAX_MIRROR_REDIRECTS {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "mirror redirect chain exceeds the {MAX_MIRROR_REDIRECTS}-redirect limit at {}",
                            sanitize_url_for_error(&current),
                        ),
                    ));
                }
                current = resolve_mirror_redirect(&current, &location).ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::ServerError,
                        format!(
                            "mirror at {} redirected to an invalid target: {}",
                            sanitize_url_for_error(&current),
                            sanitize_url_for_error(&location),
                        ),
                    )
                })?;
                redirects += 1;
            }
        }
    }
}

/// Refuse a redirect response: automatic redirects are disabled, so
/// a 3xx is an error, not a body. The Location is named (sanitized —
/// it can carry userinfo) so the caller can see where the server
/// pointed. Plain arguments: ureq's Response type is private, so the
/// call sites pass the status and header value.
fn redirect_error(status: u16, location: Option<&str>) -> GeectlError {
    let location = location
        .map(sanitize_url_for_error)
        .unwrap_or_else(|| "(no Location header)".to_string());
    GeectlError::new(
        ErrorKind::Redirect,
        format!(
            "server returned {status} and redirected to {location}; automatic redirects are disabled"
        ),
    )
}

/// Validate a caller byte cap for an in-memory capped read:
/// between 1 and `MAX_BODY_BYTES`. The capped reads add one
/// to the cap, so an unchecked cap overflows for
/// `usize::MAX` (a panic in debug builds, a silent empty
/// read in release); a cap past the transport limit is not
/// a bigger read — it is a request the transport cannot
/// serve, and the streamed capped read is its form. A
/// caller-side refusal is still the call returning an
/// error: it counts like an executor error (see
/// [`crate::metrics`]), with no request sent.
fn validate_byte_cap(max_bytes: usize) -> Result<(), GeectlError> {
    if max_bytes == 0 || max_bytes > MAX_BODY_BYTES {
        metrics::global().record_http_error();
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("byte cap must be between 1 and {MAX_BODY_BYTES}"),
        ));
    }
    Ok(())
}

/// Read a response body with a cap, as raw bytes. Reads at most
/// `MAX_BODY_BYTES + 1` bytes; a body longer than the cap fails with
/// `ServerError` instead of growing the process without bound. The
/// `+ 1` distinguishes "at the cap" (accepted) from "over the cap"
/// (rejected). Bytes are read first and converted to UTF-8 after the
/// cap check: converting while reading would split a multi-byte
/// character at the cap (and report the over-cap body as a network
/// error), and an in-cap body that is not valid UTF-8 is a server
/// error, not a transport failure.
fn read_body_bytes_capped(reader: impl Read) -> Result<Vec<u8>, GeectlError> {
    read_body_bytes_capped_at(reader, MAX_BODY_BYTES, ErrorKind::ServerError)
}

/// Whether one streamed chunk of `chunk` bytes crosses a
/// `max_bytes` cap with `bytes` already written: the shared
/// cap check of the streamed reads. The subtraction form
/// cannot overflow: `bytes` never passes the cap (the chunk
/// that would cross it is refused unwritten), and a cap at
/// `u64::MAX` refuses nothing instead of wrapping.
fn stream_chunk_exceeds_cap(bytes: u64, chunk: usize, max_bytes: u64) -> bool {
    chunk as u64 > max_bytes.saturating_sub(bytes)
}

/// Read a response body with a caller-supplied cap: at most
/// `max_bytes + 1` bytes are pulled from the reader, so a body over
/// the cap fails with `kind` instead of filling memory — the
/// bounded-read counterpart of [`read_body_bytes_capped`], which
/// caps at the transport limit. Precondition: `max_bytes` is between
/// 1 and `MAX_BODY_BYTES` — the public entry points validate the cap
/// before calling, so the `+ 1` here cannot overflow.
fn read_body_bytes_capped_at(
    reader: impl Read,
    max_bytes: usize,
    kind: ErrorKind,
) -> Result<Vec<u8>, GeectlError> {
    let mut bytes = Vec::new();
    reader
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(body_read_error)?;
    if bytes.len() > max_bytes {
        return Err(GeectlError::new(
            kind,
            format!("response body exceeds the {max_bytes}-byte limit"),
        ));
    }
    Ok(bytes)
}

/// Parse a `Content-Range` header: `bytes <first>-<last>/<total>`
/// or `bytes */<total>` for an unsatisfied range. Returns the
/// byte range (or `None` for an unsatisfied range) with the
/// complete length. A `*` total or anything malformed is `None`:
/// without a total the whole-file contract cannot be checked.
/// The unit is matched case-insensitively (RFC 9110), and a
/// satisfied range must be coherent — `last < total` — before
/// the total can be trusted for the oversize check: a range
/// like `bytes 0-99/50` claims a total its own bounds
/// contradict, so it parses as unusable instead of confirming
/// an oversize representation.
/// The numbers are ASCII digits only: `u64` parsing accepts a
/// leading `+`, which the range grammar (`1*DIGIT`) does not
/// allow, so a `+8` total must not drive the size verdict and a
/// `+0` total must not confirm an empty 416.
fn parse_content_range(value: &str) -> Option<(Option<(u64, u64)>, u64)> {
    let prefix = value.get(..6)?;
    if !prefix.eq_ignore_ascii_case("bytes ") {
        return None;
    }
    let rest = &value[6..];
    let (range, total) = rest.split_once('/')?;
    let total = parse_range_number(total)?;
    if range == "*" {
        return Some((None, total));
    }
    let (first, last) = range.split_once('-')?;
    let first = parse_range_number(first)?;
    let last = parse_range_number(last)?;
    if last < first || last >= total {
        return None;
    }
    Some((Some((first, last)), total))
}

/// Parse a range number: ASCII digits only, no sign, no spaces.
/// `u64::from_str` accepts a leading `+`, which the range grammar
/// (RFC 9110 `1*DIGIT`) does not allow.
fn parse_range_number(value: &str) -> Option<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// The single value of a header, or `None` when the response
/// carries zero or more than one field: a duplicated field is
/// ambiguous, and neither path may trust the first field alone —
/// a second `Content-Range` can describe a different range than
/// the first.
fn single_header<'a>(
    headers: &'a ureq::http::header::HeaderMap,
    name: &str,
) -> Option<&'a ureq::http::header::HeaderValue> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    Some(first)
}

/// Whether every `Content-Encoding` field says identity: any
/// other coding — or a value that cannot be read — means the body
/// is not the identity representation. All fields are inspected,
/// not just the first: a second field can carry the coding the
/// first one hides. An absent field reads as identity here, but
/// that is only a statement about the headers as seen: it proves
/// nothing on its own for a chunked response, where a decoded
/// coded response arrives with no encoding field at all — see
/// [`declares_identity_encoding`].
fn is_identity_encoded(headers: &ureq::http::header::HeaderMap) -> bool {
    headers.get_all("content-encoding").iter().all(|value| {
        value
            .to_str()
            .map(|encoding| encoding.trim().eq_ignore_ascii_case("identity"))
            .unwrap_or(false)
    })
}

/// Whether the response explicitly declares identity encoding:
/// at least one `Content-Encoding` field is present and every
/// field says identity. This is the chunked proof only when no
/// recording exists: ureq decodes a coded response and strips
/// its encoding header before this code sees it, so a coded
/// chunked response arrives with no encoding field at all —
/// exactly like an unencoded one. Absence therefore proves
/// nothing on chunked framing, and only an explicit declaration
/// proves the body arrived as identity. The capped read prefers
/// the recorded original coding (see [`framing_proves_identity`])
/// and uses this only when the read did not go through a
/// recording agent, or the head never completed.
fn declares_identity_encoding(headers: &ureq::http::header::HeaderMap) -> bool {
    headers.get("content-encoding").is_some() && is_identity_encoded(headers)
}

/// The single `Content-Length` value, or `None` when the response
/// carries zero, more than one, or an unreadable field: a
/// duplicated or malformed length proves nothing about the wire
/// bytes, so it counts as no length at all. The numbers are ASCII
/// digits only (see [`parse_range_number`]).
fn single_content_length(headers: &ureq::http::header::HeaderMap) -> Option<u64> {
    single_header(headers, "content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(parse_range_number)
}

/// Whether the response is chunked-framed, validating every
/// `Transfer-Encoding` token: a list containing `chunked` does
/// not mean every transfer coding was removed — a `gzip` coding
/// in the same list would arrive as coded bytes, since ureq
/// decodes content codings, not transfer codings. Only `chunked`
/// is supported: any other token, or a value that cannot be read
/// as text, refuses the response. A repeated `chunked` token —
/// in one field or across fields — refuses too: chunked may be
/// applied only once, and the transport dechunks only once.
fn chunked_transfer(headers: &ureq::http::header::HeaderMap) -> Result<bool, GeectlError> {
    let mut chunked = false;
    for value in headers.get_all("transfer-encoding").iter() {
        let text = value.to_str().map_err(|_| {
            GeectlError::new(
                ErrorKind::ServerError,
                "Transfer-Encoding header cannot be read as text",
            )
        })?;
        for token in text.split(',') {
            let token = token.trim();
            // An empty token carries no coding — a trailing comma
            // (`chunked,`) or a doubled one — so it is ignored
            // rather than refused as an unsupported coding.
            if token.is_empty() {
                continue;
            }
            if token.eq_ignore_ascii_case("chunked") {
                // `chunked` may be applied only once: a second
                // token — in the same field or another one —
                // means the body was chunked twice, and ureq
                // dechunks only once, so the inner framing
                // would arrive as file content. Refuse it
                // before any bytes are returned.
                if chunked {
                    return Err(GeectlError::new(
                        ErrorKind::ServerError,
                        "response applies chunked Transfer-Encoding more than once; only a single chunked coding is supported",
                    ));
                }
                chunked = true;
            } else {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "response uses unsupported transfer coding {token:?}; only chunked is supported"
                    ),
                ));
            }
        }
    }
    Ok(chunked)
}

/// Whether the response framing accounts for the body length,
/// and the framing is unambiguous: exactly one framing mode,
/// with only supported transfer codings. A single
/// `Content-Length` matching the range length — for a `200` any
/// single length counts, since the capped read bounds the body
/// itself — or chunked framing with the recorded coding proving
/// identity (an explicit identity declaration when no recording
/// exists). Two framing claims conflict: chunked framing
/// takes precedence over `Content-Length` in ureq, so a response
/// carrying both cannot prove its length either way and is
/// refused — and the conflict is the presence of any
/// `Content-Length` field, not a parseable one: repeated
/// identical lengths or an unparsable field make
/// `single_content_length` return `None`, so presence is checked
/// separately from parsing. A length that survived proves the
/// response was not decoded: when ureq decodes a coded response
/// it strips `Content-Encoding` and `Content-Length` before this
/// code sees it, so a coded length-delimited response arrives
/// with neither a length nor chunked framing and is refused here.
/// A coded chunked response is indistinguishable from an
/// unencoded one once decoded — decoding strips the encoding but
/// leaves the chunked framing — so chunked framing proves
/// identity from the origin's `Content-Encoding` as recorded on
/// the wire (`original`, captured by the recording transport
/// before ureq strips it): no coding declared proves identity,
/// any other coding refuses. Without a recording, the explicit
/// `Content-Encoding: identity` declaration is the only proof —
/// a chunked response with no encoding field is refused, because
/// its coding cannot be proved. A decoded byte count cannot stand
/// in for that proof: on a `206` it does not establish that
/// `Content-Range` describes the returned representation.
/// Chunked framing is trusted only on HTTP/1.1, where ureq
/// dechunks it: an HTTP/1.0 response carrying the header is read
/// close-delimited instead, so its chunk framing would arrive as
/// the file.
fn framing_proves_identity(
    headers: &ureq::http::header::HeaderMap,
    range_len: Option<u64>,
    original: Option<&OriginalCoding>,
    version: ureq::http::Version,
) -> Result<bool, GeectlError> {
    let chunked = chunked_transfer(headers)?;
    if chunked {
        // ureq only dechunks HTTP/1.1: an HTTP/1.0 response
        // carrying `Transfer-Encoding: chunked` is read
        // close-delimited, so its body is the raw chunk framing,
        // not the file. Refuse the framing before those bytes are
        // returned.
        if version == ureq::http::Version::HTTP_10 {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                "response uses chunked Transfer-Encoding with HTTP/1.0; ureq does not dechunk HTTP/1.0 responses",
            ));
        }
        // With chunked framing, the presence of any
        // `Content-Length` field is itself the conflict: a
        // repeated or unparsable field is still a length claim
        // beside the chunked framing, even though it parses to
        // no single length.
        if headers.get("content-length").is_some() {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                "response uses conflicting framing: Content-Length and chunked Transfer-Encoding",
            ));
        }
        // The recorded coding decides when it exists: the
        // transport captured the origin's `Content-Encoding`
        // before ureq's transparent decoding stripped it, so an
        // ordinary unencoded chunked response — no coding
        // declared — proves identity, and a coded one refuses.
        // Without a recording, the explicit identity declaration
        // is the only proof, as before.
        return Ok(match original {
            Some(original) => original.is_identity(),
            None => declares_identity_encoding(headers),
        });
    }
    match single_content_length(headers) {
        Some(len) => Ok(range_len.is_none_or(|n| len == n)),
        None => Ok(false),
    }
}

/// Read a ranged response body as a whole file, with a
/// `max_bytes` byte cap. A `206` is a partial response, so the
/// `Content-Range` must prove the range is the whole file: it
/// starts at 0, ends at the complete length, and the received
/// bytes match it. A complete length over the cap is a confirmed
/// oversize representation — [`ErrorKind::ContentTooLarge`] —
/// even when the returned slice fits the cap: returning it as
/// success would present a partial file as whole. A `206`
/// without a usable `Content-Range`, or a body that does not
/// match it, is a server error. Only `200` takes the bounded
/// fallback for a server that ignored the range: the body is
/// the whole file, read capped at `max_bytes`. Any other 2xx
/// (a `204` with no body, a `202` that accepted but did not
/// serve) cannot count as a successful file read. The range
/// check and the bytes it checks stay on one representation:
/// the request asks for identity encoding (see
/// `get_bytes_with_headers`), and a `206` must prove it arrived
/// that way before the range metadata is used: every
/// `Content-Encoding` field must say identity, and the framing
/// must account for the body — a single `Content-Length` equal
/// to the range length, or chunked framing with the recorded
/// coding proving identity (an explicit identity declaration
/// when no recording exists). A `Content-Length` is not required
/// on its own — a chunked response carries none — but a response
/// with neither a matching length nor chunked framing proving
/// identity cannot prove it arrived as identity, so it is
/// refused; a declared length is never consulted for the size
/// verdicts, so a framing claim cannot bless or condemn the
/// body. The encoding header alone cannot prove identity: when
/// ureq decodes a coded response it strips `Content-Encoding`
/// and `Content-Length` before this code sees it, so a coded
/// length-delimited response arrives with neither — the framing
/// proof refuses it there. A chunked coded response is
/// indistinguishable from chunked identity once decoded —
/// decoding strips the encoding but leaves the chunked framing —
/// so chunked framing proves identity from the origin's coding
/// as recorded on the wire: a coded chunked response refuses,
/// and an unencoded one reads; without a recording, only an
/// explicit identity declaration proves it — a chunked response
/// with no encoding field is refused, because its coding cannot
/// be proved (see `framing_proves_identity`). A decoded byte
/// count cannot stand in for that proof: on a `206` it does not
/// establish that `Content-Range` describes the returned
/// representation. `original` is the origin's
/// `Content-Encoding` as recorded on the wire (see
/// `build_recording_agent`); `None` means no recording exists,
/// and the guard falls back to the headers it sees.
/// The `200` fallback upholds the same identity-only rule: a
/// coded response is refused rather than returned as the file.
/// The charset a response would be transcoded from, when
/// `Body::into_reader()` would transcode it: a `text/*`
/// `Content-Type` with a non-UTF-8 charset. With ureq's
/// `charset` feature enabled — which a downstream crate can
/// enable by feature unification — the reader transcodes such a
/// body to UTF-8, so valid framing and a matching byte count do
/// not prove the bytes are unchanged. The capped read refuses
/// these responses instead of returning transcoded bytes as the
/// file. The trigger mirrors ureq 3.6.1's own parsing exactly
/// (`split_content_type` + `charset_decoder` in `body/mod.rs`):
/// case-insensitive mime type starting `text/`, the last
/// case-insensitive `charset=` parameter (a quoted value is the
/// same label as the unquoted token), resolved with
/// `Encoding::for_label` — which defaults an unknown label to
/// UTF-8. A non-canonical UTF-8 alias (`unicode-1-1-utf-8`)
/// therefore passes through unchanged in ureq and is not refused
/// here. The check is conservative: any
/// charset resolving to a non-UTF-8 encoding refuses, since the
/// capped path cannot know whether the feature is enabled in the
/// final build.
fn transcoding_charset(headers: &ureq::http::header::HeaderMap) -> Option<String> {
    let content_type = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())?;
    let mut parts = content_type.split(';');
    let mime = parts.next().unwrap_or("").trim();
    if !mime
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("text/"))
    {
        return None;
    }
    // The last parameter wins, as in ureq: a later charset
    // overrides an earlier one. Parameter names are
    // case-insensitive, and a quoted value is equivalent to the
    // unquoted token.
    let mut charset = None;
    for segment in parts {
        let Some((name, value)) = segment.trim().split_once('=') else {
            continue;
        };
        if name.eq_ignore_ascii_case("charset") {
            charset = Some(
                value
                    .strip_prefix('"')
                    .and_then(|value| value.strip_suffix('"'))
                    .unwrap_or(value),
            );
        }
    }
    let label = charset?;
    let encoding = encoding_rs::Encoding::for_label(label.as_bytes()).unwrap_or(encoding_rs::UTF_8);
    if encoding == encoding_rs::UTF_8 {
        return None;
    }
    Some(label.to_string())
}

/// Refuse a raw-byte response whose body ureq would transcode:
/// the reader would rewrite the bytes, so they cannot be
/// returned or written as the file. The refusal names the
/// charset; the status is the response's own. The guard is scoped
/// to the capped read (`read_ranged_body`): the existing byte
/// and file reads return the bytes as ureq yields them, so their
/// callers keep their behavior.
fn refuse_transcoding_charset(
    headers: &ureq::http::header::HeaderMap,
    status: u16,
) -> Result<(), GeectlError> {
    if let Some(charset) = transcoding_charset(headers) {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "{status} response declares text charset {charset:?}; ureq transcodes it to UTF-8 when the charset feature is enabled, so the raw-byte path cannot return the bytes as the file"
            ),
        ));
    }
    Ok(())
}

fn read_ranged_body(
    resp: ureq::http::Response<ureq::Body>,
    max_bytes: usize,
    original: Option<&OriginalCoding>,
) -> Result<Vec<u8>, GeectlError> {
    let status = resp.status().as_u16();
    if status == 200 || status == 206 {
        refuse_transcoding_charset(resp.headers(), status)?;
    }
    if status == 206 {
        // The range metadata is only used once the response has
        // proved it is identity-encoded: a coded response makes
        // the total describe the encoded representation while the
        // body and cap apply to decoded bytes. Every encoding
        // field is inspected, and a value that cannot be read is
        // refused rather than treated as absent: the first field
        // alone cannot prove the body is uncoded. The header
        // alone cannot prove it either: when a downstream crate
        // enables ureq's `gzip` feature, ureq decodes a coded
        // response and strips its encoding and length headers
        // before this code sees it — so the framing must account
        // for the body too (see `framing_proves_identity`).
        if !is_identity_encoded(resp.headers()) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                "206 response does not establish identity encoding; ranged reads need identity",
            ));
        }
        // The range must be unambiguous: a second Content-Range
        // field can describe a different range than the first, so
        // a duplicated field proves nothing.
        let range = single_header(resp.headers(), "content-range")
            .and_then(|value| value.to_str().ok())
            .and_then(parse_content_range);
        let Some((Some((first, last)), total)) = range else {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                "206 response without a usable Content-Range header",
            ));
        };
        // The body is validated against the range, independently
        // of framing: no Content-Length is required — a chunked
        // identity response carries none — and a declared length
        // is never consulted. The read is bounded at the smaller
        // of the range length and the caller cap, so a lying range
        // must not drive the allocation. A body over
        // the cap is ContentTooLarge when the range itself is
        // over the cap — the total is necessarily over it too;
        // a body over a shorter range is a length mismatch, a
        // server error.
        let range_len = last - first + 1;
        // The framing must account for the range length before
        // the body is read: a coded length-delimited response
        // arrives with its length stripped, so neither a matching
        // length nor chunked framing leaves the
        // representation unestablished.
        if !framing_proves_identity(resp.headers(), Some(range_len), original, resp.version())? {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                "206 response does not establish identity encoding; ranged reads need identity",
            ));
        }
        let read_cap = range_len.min(max_bytes as u64);
        let over_cap_kind = if range_len > max_bytes as u64 {
            ErrorKind::ContentTooLarge
        } else {
            ErrorKind::ServerError
        };
        let bytes = read_body_bytes_capped_at(
            resp.into_body().into_reader(),
            read_cap as usize,
            over_cap_kind,
        )?;
        if bytes.len() as u64 != range_len {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "206 body is {} bytes, Content-Range says {range_len}",
                    bytes.len()
                ),
            ));
        }
        // The complete length is checked once the body has proved
        // the range coherent: a representation over the cap is
        // confirmed oversize, and it outranks the coverage check
        // below — a `bytes 0-7/100` range is both partial and
        // oversize, and the caller must hear the oversize, not a
        // coverage complaint. A short body never reaches this
        // check: the body-length check above refuses it first.
        if total > max_bytes as u64 {
            return Err(GeectlError::new(
                ErrorKind::ContentTooLarge,
                format!("ranged representation is {total} bytes, over the {max_bytes}-byte cap"),
            ));
        }
        if first != 0 || last.checked_add(1) != Some(total) {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "206 Content-Range bytes {first}-{last}/{total} does not cover the whole file"
                ),
            ));
        }
        return Ok(bytes);
    }
    if status != 200 {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!("{status} response cannot be read as a file"),
        ));
    }
    // The fallback upholds the same identity-only rule as the
    // 206 path: a coded 200 is refused, so the fallback can never
    // return coded bytes as the file. The header alone cannot
    // prove it — decoding strips a coded response's encoding and
    // length headers — so the framing must account for the body
    // too (see `framing_proves_identity`).
    if !is_identity_encoded(resp.headers()) {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            "200 response does not establish identity encoding; ranged reads need identity",
        ));
    }
    if !framing_proves_identity(resp.headers(), None, original, resp.version())? {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            "200 response does not establish identity encoding; ranged reads need identity",
        ));
    }
    read_body_bytes_capped_at(
        resp.into_body().into_reader(),
        max_bytes,
        ErrorKind::ContentTooLarge,
    )
}

/// Read a response body with a cap, transcoding it to UTF-8 (see
/// [`decode_mixed_utf8`]): the transcoding read for a body that is not
/// machine-read, where one bad byte must not fail the whole read. The cap is
/// the same as `read_body_bytes_capped`, so an over-cap body still fails.
fn read_response_body_transcoded(reader: impl Read) -> Result<String, GeectlError> {
    let bytes = read_body_bytes_capped(reader)?;
    Ok(decode_mixed_utf8(&bytes))
}

/// What to do with a non-2xx status. `Return` ends the call with this
/// error; `Retry` records it and retries (transient only).
enum StatusAction {
    Return(GeectlError),
    Retry(GeectlError),
}

/// Map a non-2xx status to an error and a retry decision. Only
/// transient failures retry; anything the caller can fix is
/// returned immediately, so a retry never repeats a caller error.
/// `summary` is the server's own diagnosis from the error body (see
/// [`status_summary`]): when present it is appended to the code, so the error
/// names the cause instead of only the URL and status.
fn status_action(code: u16, safe_url: &str, summary: Option<&str>) -> StatusAction {
    // The server's diagnosis, when the error body carried one.
    let suffix = summary.map(|s| format!(": {s}")).unwrap_or_default();
    let action = match code {
        404 => StatusAction::Return(GeectlError::new(
            ErrorKind::NotFound,
            format!("{safe_url} returned 404{suffix}"),
        )),
        401 | 407 => StatusAction::Return(GeectlError::new(
            ErrorKind::AuthFailed,
            format!("{safe_url} returned {code}{suffix}"),
        )),
        // 403 is a permission denial, not bad credentials (an absent or invalid token answers 401):
        // the remediation names the permission ask, never the credentials. The
        // specific ask stays with
        // the call sites that know it (`write_permission_denied`).
        403 => StatusAction::Return(
            GeectlError::new(
                ErrorKind::AuthFailed,
                format!("{safe_url} returned {code}{suffix}"),
            )
            .with_remediation(
                "permission denied: ask the owner to grant permission for this operation",
            ),
        ),
        // 409 maps to AlreadyExists, not InvalidInput, so a
        // caller can match the conflict specifically — the fork
        // race re-reads its target only on AlreadyExists.
        409 => StatusAction::Return(GeectlError::new(
            ErrorKind::AlreadyExists,
            format!("{safe_url} returned 409{suffix}"),
        )),
        // 408 is the server timing out on the request: retry it as a
        // timeout, not as a caller error.
        408 => StatusAction::Retry(GeectlError::new(
            ErrorKind::Timeout,
            format!("{safe_url} returned 408{suffix}"),
        )),
        // 410 means the resource is gone for good: the same terminal
        // answer as 404, not a caller error to fix and retry.
        410 => StatusAction::Return(GeectlError::new(
            ErrorKind::NotFound,
            format!("{safe_url} returned 410{suffix}"),
        )),
        // 429 is the server telling us to slow down: map it as
        // a rate limit, not a server fault, so a caller can
        // match the throttling specifically. The retry executor
        // retries it only with a usable `Retry-After` (see
        // `retry_delay`); the single-attempt paths return it.
        429 => StatusAction::Retry(GeectlError::new(
            ErrorKind::RateLimited,
            format!("{safe_url} returned 429{suffix}"),
        )),
        // 5xx are transient: the server is itself at fault.
        500..=599 => StatusAction::Retry(GeectlError::new(
            ErrorKind::ServerError,
            format!("{safe_url} returned {code}{suffix}"),
        )),
        // Any other 4xx is the caller's fault — 409 is handled
        // above, as AlreadyExists. Retrying would not help.
        400..=499 => StatusAction::Return(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("{safe_url} returned {code}{suffix}"),
        )),
        _ => StatusAction::Return(GeectlError::new(
            ErrorKind::ServerError,
            format!("{safe_url} returned {code}{suffix}"),
        )),
    };
    // The status rides on the error as a typed datum: a caller
    // that must tell a 403 from a 401 matches on it, never on
    // the context string.
    match action {
        StatusAction::Return(err) => StatusAction::Return(err.with_status(code)),
        StatusAction::Retry(err) => StatusAction::Retry(err.with_status(code)),
    }
}

/// What a retry log line names for a transient status: the code,
/// plus the server's own diagnosis when the error body carried
/// one. The summary is the cause; a bare code does not say why
/// the server refused, and the returned error already carries it
/// — the logged lines must not drop it.
/// Attach the may-have-applied signal to a failed mutation when an
/// earlier attempt of the same call already failed ambiguously: a
/// lost response on an earlier attempt means the mutation may have
/// applied even when the final error is itself a definitive refusal
/// (a 429, a redirect, a TLS failure). Only PUT mutates through the
/// retry executor — GET and HEAD are reads, so the signal never rides
/// them — and the flag is what the pool-create recovery reads, so it
/// must survive whatever the last attempt returned.
fn flag_mutation_uncertainty(err: GeectlError, uncertain: bool, method: &str) -> GeectlError {
    if uncertain && method == "PUT" {
        err.with_may_have_applied()
    } else {
        err
    }
}

fn retry_outcome(status: u16, summary: Option<&str>) -> String {
    match summary {
        Some(summary) => format!("{status}: {summary}"),
        None => status.to_string(),
    }
}

/// The OBS search result-limit marker: the `<status code>` the
/// server returns when a search exceeds its configured result
/// limit (HTTP 403). The code attribute is the discriminator — a
/// genuine auth 403 carries a different code — and the match is a
/// substring search for that attribute form.
const SEARCH_RESULT_LIMIT_CODE: &str = "code=\"search_results_exceed_configured_limit\"";

/// The longest `<summary>` kept in an error: a diagnosis, not the body.
const STATUS_SUMMARY_MAX_CHARS: usize = 1024;

/// The longest error body read for a diagnosis on the capped-read
/// path: an error body is only inspected for a short diagnosis (see
/// [`STATUS_SUMMARY_MAX_CHARS`]), so 8 KiB keeps every real status
/// document whole while bounding the read far below the shared
/// transport limit.
const ERROR_BODY_DIAGNOSTIC_CAP: usize = 8 * 1024;

/// The server's own diagnosis from an error body: the `<summary>`
/// text of an OBS `<status>` document, or the `message` field of a
/// Gitea JSON error body (`{"message": "..."}`) — whichever parses.
/// The text is stripped of terminal controls, collapsed to one line,
/// and capped: a diagnosis, not the body.
fn status_summary(body: &str) -> Option<String> {
    obs_status_summary(body)
        .or_else(|| json_error_message(body))
        .and_then(|raw| clean_summary(&raw))
}

/// The `<summary>` text of an OBS `<status>` error body, if the body parses as
/// one: the root must be a `<status>` element with a `code` attribute and a
/// direct `<summary>` child, and the text is XML-unescaped.
fn obs_status_summary(body: &str) -> Option<String> {
    let doc = XmlDoc::parse(body).ok()?;
    if doc.root_name() != "status" {
        return None;
    }
    if !doc.root_attr("code").is_some_and(|code| !code.is_empty()) {
        return None;
    }
    let raw = doc.child("summary")?;
    let (tag_end, self_closing) = scan_tag(&raw, 0)?;
    if self_closing {
        return None;
    }
    let close = raw.rfind("</summary>")?;
    let inner = &raw[tag_end..close];
    if inner.contains('<') {
        return None;
    }
    Some(xml_unescape(inner))
}

/// The `message` field of a Gitea JSON error body, if the body parses as a JSON
/// object carrying one as a string. Any other shape — not JSON, not an object,
/// no string `message` — is not a diagnosis.
fn json_error_message(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    value.get("message")?.as_str().map(str::to_string)
}

/// Clean a server diagnosis for the error message: strip terminal controls,
/// redact credential shapes (the diagnosis is echoed into the error and the
/// debug retry line, so a credential the server names must not ride along),
/// collapse to one line, cap it. Redaction runs before the cap, so a secret
/// cannot straddle the cap boundary. An empty result is no diagnosis.
fn clean_summary(raw: &str) -> Option<String> {
    let summary = crate::debug::redact_text_leaf(&strip_terminal_controls(raw));
    let summary = summary.split_whitespace().collect::<Vec<_>>().join(" ");
    let summary: String = summary.chars().take(STATUS_SUMMARY_MAX_CHARS).collect();
    if summary.is_empty() {
        None
    } else {
        Some(summary)
    }
}

/// Map a non-2xx status with its response body to an error and a
/// retry decision. A 403 whose body carries the search result-limit
/// code is a result-limit refusal, not an auth failure: the caller
/// narrows the search instead of checking credentials. Any other
/// status maps as [`status_action`] maps it, with the body's diagnosis appended
/// when the body carries one (see [`status_summary`]) — so the error names the
/// cause the server gave, not just the URL and status. A 403 without the marker
/// still maps as an auth failure, summary or not: the marker is the only
/// body-driven mapping change, and the limit refusal keeps its code-only
/// message.
fn status_action_with_body(code: u16, safe_url: &str, body: &str) -> StatusAction {
    if code == 403 && body.contains(SEARCH_RESULT_LIMIT_CODE) {
        return StatusAction::Return(
            GeectlError::new(
                ErrorKind::ResultLimitExceeded,
                format!("{safe_url} returned 403"),
            )
            .with_status(403),
        );
    }
    status_action(code, safe_url, status_summary(body).as_deref())
}

/// Read an error response body for the status mapping: capped like
/// any other body, lossy UTF-8 (an error body is only inspected
/// for a marker, never parsed), empty when unreadable or over the
/// cap — the code-only mapping still applies then.
fn read_error_body(reader: impl Read) -> String {
    read_error_body_capped(reader, MAX_BODY_BYTES)
}

/// Read an error response body with a caller-supplied cap: the
/// diagnostic counterpart of [`read_error_body`]. An error body
/// is only ever inspected for a short diagnosis (see
/// [`STATUS_SUMMARY_MAX_CHARS`]), so a caller whose body cap is
/// far below the transport limit bounds the diagnosis read
/// instead of buffering the shared limit to learn a status.
fn read_error_body_capped(reader: impl Read, cap: usize) -> String {
    match read_body_bytes_capped_at(reader, cap, ErrorKind::ServerError) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => String::new(),
    }
}

/// True when the URL's authority carries userinfo (`user` or
/// `user:pass` before the last `@`). Only the authority is inspected:
/// an `@` in the path or query is not userinfo. The last `@`
/// separates userinfo from the host, so an `@` inside a password
/// does not end the userinfo. A `://` in the query or fragment is
/// not the scheme delimiter (see `crate::url::after_leading_scheme`).
fn url_has_userinfo(url: &str) -> bool {
    // The `://` counts only when it is the leading scheme
    // delimiter: a query-supplied one belongs to the nested URL,
    // and splitting on it reads the nested host instead of the
    // original authority.
    let Some(after_scheme) = crate::url::after_leading_scheme(url) else {
        // No `://`: a malformed single-slash scheme
        // (`http:/user:pass@host/path`) still carries its
        // authority after the one slash — the WHATWG URL parser
        // normalises the single slash away for special schemes,
        // so the credential would travel as basic auth unless
        // the transport guard sees it. The scheme shape mirrors
        // `single_slash_scheme_has_userinfo` in `crate::url`,
        // but the `@` here is literal only, like the `://`
        // arm above: an encoded separator is host data, not a
        // userinfo delimiter.
        return single_slash_scheme_has_literal_userinfo(url);
    };
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    after_scheme[..authority_end].contains('@')
}

/// True when a malformed single-slash scheme URL
/// (`http:/user:pass@host/path`) carries a literal `@` in the first
/// segment after the one slash — the authority-like position the
/// `://` split cannot see. The scheme check mirrors
/// `single_slash_scheme_has_userinfo` in `crate::url`: at least two
/// characters, so a drive-letter path (`C:/user@host`) never counts.
fn single_slash_scheme_has_literal_userinfo(url: &str) -> bool {
    let Some(slash) = url.find('/') else {
        return false;
    };
    let Some(scheme) = url[..slash].strip_suffix(':') else {
        return false;
    };
    if scheme.len() < 2
        || !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
    {
        return false;
    }
    let after_slash = &url[slash + 1..];
    let authority_end = after_slash
        .find(['/', '?', '#'])
        .unwrap_or(after_slash.len());
    after_slash[..authority_end].contains('@')
}

/// Refuse to send credentials over cleartext http, except to a loopback
/// host (127.0.0.0/8, ::1, localhost) where the traffic never leaves
/// the host. Real servers are addressed through `UrlBuilder`, which
/// requires `https://`; this is the second guard, for callers that pass
/// a raw URL. The loopback exception exists so tests can exercise auth
/// against a local server with fixture credentials — never a real
/// endpoint, never a real credential. A userinfo URL carries a
/// credential in the URL itself, so the transport check applies to it
/// even when no `Credentials` are configured.
fn require_credentials_transport(url: &str, credentials: &Credentials) -> Result<(), GeectlError> {
    if url_has_userinfo(url) && !url.starts_with("https://") && !is_loopback_url(url) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "a URL with userinfo requires an https:// URL (http:// is allowed only for loopback hosts)",
        ));
    }
    if matches!(credentials, Credentials::None) {
        return Ok(());
    }
    if url.starts_with("https://") {
        return Ok(());
    }
    if is_loopback_url(url) {
        return Ok(());
    }
    Err(GeectlError::new(
        ErrorKind::InvalidInput,
        "credentials require an https:// URL (http:// is allowed only for loopback hosts)",
    ))
}

/// True when the URL's host is loopback (localhost, 127.0.0.0/8, ::1).
/// Only the authority is inspected; a loopback string in the path or
/// query does not count, and a DNS name that merely starts with
/// "127." (e.g. `127.0.0.1.evil.com`) is not loopback — the host must
/// parse as an IP in the loopback range, or be localhost. A
/// `://` in the query or fragment is not the scheme delimiter
/// (see `crate::url::after_leading_scheme`).
///
/// Public so the live-test harness (`tests/gitea.rs`) shares the one
/// check the transport guard uses, instead of a copy that can drift.
pub fn is_loopback_url(url: &str) -> bool {
    // The `://` counts only when it is the leading scheme
    // delimiter: a query-supplied loopback host is not the
    // transport host, and a scheme-less
    // string names no host (`127.0.0.1/x` is not loopback).
    // An scp-like remote never reaches the HTTP transport guard.
    // The library owns the bracket and userinfo cases the old
    // split handled by hand (`http://[::1]evil.com` is not a
    // bracketed host, an unterminated bracket is not a host).
    if crate::url::after_leading_scheme(url).is_none() {
        return false;
    }
    let Some(remote) = crate::remote_url::parse_remote_url(url) else {
        return false;
    };
    let Some(host) = remote.host else {
        return false;
    };
    // The parser lowercases the host, so the comparison is exact.
    if host == "localhost" {
        return true;
    }
    matches!(host.parse::<std::net::IpAddr>(), Ok(ip) if ip.is_loopback())
}

/// Open one event stream on a ready agent: one attempt, the
/// response must be 2xx with a `text/event-stream` content type.
/// The agent's own timeouts bound the open; the caller bounds
/// the wait for it (see [`HttpClient::get_event_stream`]). A
/// sent attempt counts in `http_requests` here; the
/// `http_errors` increment lives at the `get_event_stream`
/// boundary, once per call, so a guard refusal or a caller
/// timeout counts exactly once even when this thread finishes
/// after the caller stopped waiting.
fn open_event_stream(
    agent: ureq::Agent,
    url: &str,
) -> Result<Box<dyn std::io::BufRead + Send>, GeectlError> {
    let result = agent.get(url).header("Accept", "text/event-stream").call();
    record_attempt_if_sent(&result, false);
    let response = result.map_err(|e| {
        let classified = classify_send_error(&e, ErrorKind::NetworkError, url);
        GeectlError::new(classified.kind, classified.message)
    })?;
    let status = response.status();
    if !(200..300).contains(&status.as_u16()) {
        // A 429 is the server throttling, not failing: it maps to
        // RateLimited like every other transport path, so a caller
        // that backs off on RateLimited does so here too.
        let kind = if status.as_u16() == 429 {
            ErrorKind::RateLimited
        } else {
            ErrorKind::ServerError
        };
        return Err(GeectlError::new(
            kind,
            format!(
                "event feed {} returned HTTP {}",
                sanitize_url_for_error(url),
                status.as_u16()
            ),
        )
        .with_status(status.as_u16())
        .with_retry_after_signal(parse_retry_after(response.headers())));
    }
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    // The media type is case-insensitive, and parameters follow
    // it (`text/event-stream; charset=utf-8`): compare the type
    // before the first `;`, not the raw header.
    let is_event_stream = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("text/event-stream");
    if !is_event_stream {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "event feed {} returned content type {content_type}",
                sanitize_url_for_error(url)
            ),
        ));
    }
    Ok(Box::new(std::io::BufReader::new(
        response.into_body().into_reader(),
    )))
}

impl HttpClient for UreqClient {
    fn get(&self, url: &str) -> Result<String, GeectlError> {
        // Resolve credentials once per call, not once per retry
        // attempt: re-resolving per attempt would re-read the secret
        // source on every retry for no reason.
        let credentials = match &self.auth {
            Some(auth) => auth.credentials()?,
            None => Credentials::None,
        };
        self.get_with(url, &credentials)
    }

    fn get_with(&self, url: &str, credentials: &Credentials) -> Result<String, GeectlError> {
        self.get_text(url, credentials, false)
    }

    fn get_with_recovery(
        &self,
        url: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        self.get_text(url, credentials, true)
    }

    fn get_with_headers(&self, url: &str, headers: &[(&str, &str)]) -> Result<String, GeectlError> {
        // Unauthenticated by design, never resolved from the auth
        // seam: the JSON APIs are public, so OBS credentials must
        // not travel to github/pypi/npm/crates — and a failing seam
        // must not fail a fetch that needs no credentials at all.
        let credentials = Credentials::None;
        self.debug_endpoint(url, &credentials);
        self.get_with_body(
            url,
            &credentials,
            None,
            headers,
            true,
            false,
            false,
            |resp, _attempt| {
                let text = self.read_response_body(resp.into_body().into_reader(), "GET", url)?;
                self.debug_body("response", "GET", url, &text);
                Ok(text)
            },
            None,
            MAX_BODY_BYTES,
        )
    }

    fn get_transcoded(&self, url: &str, credentials: &Credentials) -> Result<String, GeectlError> {
        // The endpoint selection for this read: public or authenticated,
        // reported once per call, not per attempt.
        self.debug_endpoint(url, credentials);
        self.get_with_body(
            url,
            credentials,
            Some("application/xml"),
            &[],
            true,
            false,
            false,
            |resp, _attempt| {
                let text = read_response_body_transcoded(resp.into_body().into_reader())?;
                self.debug_body("response", "GET", url, &text);
                Ok(text)
            },
            None,
            MAX_BODY_BYTES,
        )
    }

    fn get_bytes(&self, url: &str, credentials: &Credentials) -> Result<Vec<u8>, GeectlError> {
        self.get_bytes_inner(url, credentials, false, None)
    }

    fn get_bytes_recovery(
        &self,
        url: &str,
        credentials: &Credentials,
    ) -> Result<Vec<u8>, GeectlError> {
        self.get_bytes_inner(url, credentials, true, None)
    }

    fn get_bytes_capped(
        &self,
        url: &str,
        credentials: &Credentials,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        validate_byte_cap(max_bytes)?;
        self.get_bytes_inner(url, credentials, false, Some(max_bytes))
    }

    fn get_bytes_capped_recovery(
        &self,
        url: &str,
        credentials: &Credentials,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        validate_byte_cap(max_bytes)?;
        self.get_bytes_inner(url, credentials, true, Some(max_bytes))
    }

    fn get_bytes_with_headers(
        &self,
        url: &str,
        credentials: &Credentials,
        headers: &[(&str, &str)],
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        validate_byte_cap(max_bytes)?;
        // The slot is fresh for this call, so the recording is
        // this call's alone (see `get_bytes_with_headers_on_slot`).
        self.get_bytes_with_headers_on_slot(
            url,
            credentials,
            headers,
            max_bytes,
            Arc::new(Mutex::new(None)),
        )
    }

    fn get_to_file(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &Path,
    ) -> Result<u64, GeectlError> {
        self.get_to_file_inner(url, credentials, path, false, None)
    }

    fn get_to_file_recovery(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &Path,
    ) -> Result<u64, GeectlError> {
        self.get_to_file_inner(url, credentials, path, true, None)
    }

    fn get_to_file_capped(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &Path,
        max_bytes: u64,
    ) -> Result<u64, GeectlError> {
        self.get_to_file_inner(url, credentials, path, false, Some(max_bytes))
    }

    fn get_to_file_capped_recovery(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &Path,
        max_bytes: u64,
    ) -> Result<u64, GeectlError> {
        self.get_to_file_inner(url, credentials, path, true, Some(max_bytes))
    }

    fn get_event_stream(
        &self,
        url: &str,
        open_timeout: Duration,
    ) -> Result<Box<dyn std::io::BufRead + Send>, GeectlError> {
        // The stream runs on its own agent, not the shared one:
        // a server-sent event feed idles between events, past the
        // shared 30 s per-read timeout, and has
        // no end, past the shared 60 s total deadline. The open
        // runs on its own thread, so a stalled stream never holds
        // the caller past `open_timeout`: the caller waits at most
        // that long for the stream to answer, then falls back to
        // polling. The thread owns the stream agent and is never
        // joined — it dies on its own when the socket times out
        // or the response arrives: the agent bounds every phase
        // of the open (hostname lookup, connect, response
        // headers), so the thread's lifetime is bounded even when
        // the caller has already given up on it. The returned
        // reader keeps the
        // 90 s per-read timeout, so the feed can idle between
        // events once it is open. The stream agent reuses this
        // client's construction-time connect timeout and proxy,
        // not the defaults — a client built for a proxy must
        // stream through it. Credentials are resolved for the
        // transport guard only: the stream carries none, and a
        // userinfo http URL would cleartext them, so it is
        // refused here like on every other read.
        let credentials = match &self.auth {
            Some(auth) => auth.credentials()?,
            None => Credentials::None,
        };
        // Counted from here: credential resolution above is not
        // an HTTP call, but the transport guard, a failed thread
        // spawn, a caller timeout, and the open itself are this
        // call returning an error — one `http_errors` increment
        // per call, at the boundary (see [`crate::metrics`]).
        let result = (|| {
            require_credentials_transport(url, &credentials)?;
            let stream_agent = build_agent(
                self.timeout.connect,
                EVENT_STREAM_READ_TIMEOUT,
                None,
                self.proxy.clone(),
                Some(self.timeout.connect),
                Some(open_timeout),
            );
            let url = url.to_string();
            let (tx, rx) = std::sync::mpsc::channel();
            let thread_url = url.clone();
            // A thread that cannot start is a failed open, not a
            // panic: the caller falls back to polling.
            if crate::env::spawn_with_builder(std::thread::Builder::new(), move || {
                let _ = tx.send(open_event_stream(stream_agent, &thread_url));
            })
            .is_err()
            {
                return Err(GeectlError::new(
                    ErrorKind::InternalError,
                    format!(
                        "event feed {} could not start its open thread",
                        sanitize_url_for_error(&url)
                    ),
                ));
            }
            match rx.recv_timeout(open_timeout) {
                Ok(result) => result,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(GeectlError::new(
                    ErrorKind::Timeout,
                    format!(
                        "event feed {} did not answer within {open_timeout:?}",
                        sanitize_url_for_error(&url)
                    ),
                )),
                // The open errors arrive as `Ok`: a disconnect means
                // the open thread died without answering, an internal
                // failure, not a network one.
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(GeectlError::new(
                    ErrorKind::InternalError,
                    format!("event feed {} open failed", sanitize_url_for_error(&url)),
                )),
            }
        })();
        if result.is_err() {
            metrics::global().record_http_error();
        }
        result
    }

    fn get_to_file_mirror(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &Path,
        max_bytes: u64,
    ) -> Result<u64, GeectlError> {
        // Credentials belong to the mirror, not to wherever it
        // points: only the first hop carries them, later hops send
        // none, so a redirect can never smuggle them to another
        // host. The trait documents the rule; this is where it is
        // enforced.
        let mut first_hop = true;
        let result = follow_mirror_redirects(url, |current| {
            let hop_credentials = if first_hop {
                first_hop = false;
                credentials
            } else {
                &Credentials::None
            };
            self.mirror_attempt(current, hop_credentials, path, max_bytes)
        });
        // One `http_errors` increment per call, at the boundary:
        // a hop failure and a chain error after a successful hop
        // (the redirect limit, an invalid target) each count
        // once (see [`crate::metrics`]).
        if result.is_err() {
            metrics::global().record_http_error();
        }
        result
    }

    fn post_json(&self, url: &str, body: &str) -> Result<String, GeectlError> {
        // Resolve credentials once: re-resolving per attempt would
        // re-read the secret source for no reason — and there is only
        // one attempt, because POST never retries.
        let credentials = match &self.auth {
            Some(auth) => auth.credentials()?,
            None => Credentials::None,
        };
        // The JSON body goes through the shared single-attempt POST:
        // same transport guard, same error mapping, Content-Type
        // application/json.
        self.post_with_content_type(url, body, "application/json", &credentials)
    }

    fn post_json_with(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // The caller's credentials, not the seam's: a client that
        // holds its own Bearer (the Gitea client) authenticates its
        // mutation as itself even when the HTTP client was built
        // with a different provider — or with none at all.
        self.post_with_content_type(url, body, "application/json", credentials)
    }

    fn put_json_with(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // The JSON PUT twin of post_json_with: the same explicit
        // credentials, but PUT semantics — retried, because the
        // collaborator and team PUTs are idempotent.
        self.put_with_content_type(url, body, "application/json", credentials)
    }

    fn patch_json_with(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // The JSON PATCH twin of post_json_with: the same explicit
        // credentials, but PATCH semantics — single-attempt, like
        // POST, because a retried partial update can apply twice.
        self.patch_with_content_type(url, body, "application/json", credentials)
    }

    fn post(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // The filing POST carries request XML.
        self.post_with_content_type(url, body, "application/xml", credentials)
    }

    fn post_text(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // The changestate POST carries a plain-text comment.
        self.post_with_content_type(url, body, "text/plain", credentials)
    }

    fn put(&self, url: &str, body: &str, credentials: &Credentials) -> Result<String, GeectlError> {
        self.put_with_content_type(url, body, "application/xml", credentials)
    }

    fn put_file(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        self.put_with_content_type(url, body, "application/octet-stream", credentials)
    }

    fn put_bytes(
        &self,
        url: &str,
        body: &[u8],
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        self.put_bytes_with_content_type(url, body, "application/octet-stream", credentials)
    }

    fn put_file_path(
        &self,
        url: &str,
        path: &Path,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        self.put_path_with_content_type(url, path, "application/octet-stream", credentials)
    }

    fn delete(&self, url: &str, credentials: &Credentials) -> Result<String, GeectlError> {
        // DELETE is never retried, like POST — and `is_retryable_method`
        // agrees: DELETE is not in the retryable set. A retried delete
        // cannot tell "the first attempt never ran" from "the first
        // attempt deleted it and the response was lost": the second
        // attempt then 404s, and the retry loop would report a
        // successful delete as NotFound. A single attempt keeps the
        // outcome honest: a timeout means "unknown, check the server
        // state", never a false failure. The caller re-issues the
        // delete itself once it has checked.
        self.delete_inner(url, None, credentials)
    }

    fn delete_json_with(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // The JSON-body twin of delete: same single attempt, same
        // explicit credentials — the cancel of a Gitea review
        // request carries the reviewer list in the body.
        self.delete_inner(url, Some((body, "application/json")), credentials)
    }

    fn delete_xml_with_body(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // The XML-body twin of delete_json_with: same single
        // attempt, same explicit credentials.
        self.delete_inner(url, Some((body, "application/xml")), credentials)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::obs::test_support::RestoreVar;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[test]
    fn retryable_methods_are_idempotent_only() {
        assert!(is_retryable_method("GET"));
        assert!(is_retryable_method("HEAD"));
        assert!(is_retryable_method("PUT"));
        assert!(!is_retryable_method("POST"));
        assert!(!is_retryable_method("PATCH"));
        // DELETE is idempotent in the HTTP sense but single-attempt
        // by design: a retried delete cannot tell a lost response
        // from a delete that never ran.
        assert!(!is_retryable_method("DELETE"));
    }

    #[test]
    fn backoff_for_doubles_per_attempt() {
        // The one backoff home: the retry loop and its debug lines
        // share it, so a drift here would show up as a wait the
        // transcript does not promise.
        assert_eq!(
            RETRY_POLICY.backoff_for(0),
            std::time::Duration::from_secs(1)
        );
        assert_eq!(
            RETRY_POLICY.backoff_for(1),
            std::time::Duration::from_secs(2)
        );
        assert_eq!(
            RETRY_POLICY.backoff_for(2),
            std::time::Duration::from_secs(4)
        );
        assert_eq!(
            RETRY_POLICY.backoff_for(3),
            std::time::Duration::from_secs(8)
        );
    }

    #[test]
    fn http_calls_record_requests_and_errors_in_the_global_counters() {
        // The wiring pin: a sent attempt counts as a request, a
        // call returning an error counts as an error. The counters
        // are process-wide and other tests record into them in
        // parallel, so the assertions are deltas of at least the
        // calls made here, never exact totals.
        let before = metrics::snapshot();
        let server = LoopbackServer::serve("hello");
        let client = UreqClient::new(Timeout::default()).unwrap();
        let body = client.get_with(&server.url(), &Credentials::None).unwrap();
        assert_eq!(body, "hello");
        let _ = server.request();
        let server = LoopbackServer::serve_status("boom", 500);
        let err = client
            .post(&server.url(), "<request/>", &Credentials::None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        let _ = server.request();
        let after = metrics::snapshot();
        assert!(
            after.http_requests >= before.http_requests + 2,
            "requests {} -> {}",
            before.http_requests,
            after.http_requests
        );
        assert!(
            after.http_errors > before.http_errors,
            "errors {} -> {}",
            before.http_errors,
            after.http_errors
        );
    }

    #[test]
    fn ureq_other_error_distinguishes_pre_send_failures() {
        // Pre-send failures never left the machine — DNS, the
        // connection, or the proxy URL — so they are network
        // errors, not server errors. Anything else stays a server
        // error. The one mapping for the verb sites and the
        // event-stream open, so this pin covers every ureq
        // catch-all.
        assert_eq!(
            ureq_other_error(&ureq::Error::HostNotFound),
            (ErrorKind::NetworkError, "network error")
        );
        assert_eq!(
            ureq_other_error(&ureq::Error::ConnectionFailed),
            (ErrorKind::NetworkError, "network error")
        );
        assert_eq!(
            ureq_other_error(&ureq::Error::InvalidProxyUrl),
            (ErrorKind::NetworkError, "network error")
        );
        assert_eq!(
            ureq_other_error(&ureq::Error::RedirectFailed),
            (ErrorKind::ServerError, "server error")
        );
        // A request ureq refused to build is the caller's invalid
        // input, not a server error; a failed proxy CONNECT never
        // reached the origin, so it is a network error.
        assert_eq!(
            ureq_other_error(&ureq::Error::BadUri("bad".to_string())),
            (ErrorKind::InvalidInput, "invalid request")
        );
        assert_eq!(
            ureq_other_error(&ureq::Error::ConnectProxyFailed("no".to_string())),
            (ErrorKind::NetworkError, "network error")
        );
    }

    #[test]
    fn pre_send_failures_do_not_count_as_sent_attempts() {
        // The `http_requests` boundary: an attempt that never
        // reached the wire (a bad URI, DNS, the connection, the
        // proxy, the TLS handshake, a resolve/connect timeout)
        // records no request; a response, an io error after
        // connect, and a later-phase timeout count as sent.
        let sent = |result: &Result<(), ureq::Error>| send_outcome_was_sent(result);
        assert!(sent(&Ok(())));
        for error in [
            ureq::Error::BadUri("bad".to_string()),
            ureq::Error::HostNotFound,
            ureq::Error::ConnectionFailed,
            ureq::Error::InvalidProxyUrl,
            ureq::Error::ConnectProxyFailed("no".to_string()),
            ureq::Error::RequireHttpsOnly("http".to_string()),
            ureq::Error::Tls("no"),
            ureq::Error::TlsRequired,
            ureq::Error::Timeout(ureq::Timeout::Resolve),
            ureq::Error::Timeout(ureq::Timeout::Connect),
            ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "refused",
            )),
            ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::HostUnreachable,
                "unreachable",
            )),
            ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "denied",
            )),
            ureq::Error::Io(std::io::Error::new(std::io::ErrorKind::NetworkDown, "down")),
            // Phase-marked shapes: a handshake io error and a
            // global deadline inside connect are pre-send by
            // phase, whatever their shape.
            tls_phase_error(ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "corrupt",
            ))),
            connect_phase_error(ureq::Error::Timeout(ureq::Timeout::Global)),
            resolve_phase_error(ureq::Error::Timeout(ureq::Timeout::Global)),
        ] {
            assert!(!sent(&Err(error)), "pre-send must not count as sent");
        }
        for error in [
            ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "reset",
            )),
            // The handshake io kinds without phase evidence are
            // post-send shapes and count as sent: kind alone
            // never proves pre-send.
            ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "corrupt",
            )),
            ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof",
            )),
            ureq::Error::Io(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "pipe")),
            ureq::Error::Timeout(ureq::Timeout::PerRead),
            ureq::Error::Timeout(ureq::Timeout::Global),
            ureq::Error::RedirectFailed,
            ureq::Error::StatusCode(500),
        ] {
            assert!(sent(&Err(error)), "sent attempt must count");
        }
        // Deterministic pre-send refusals never retry; transient
        // ones keep the retry budget.
        assert!(ureq_error_is_deterministic_pre_send(&ureq::Error::BadUri(
            "bad".to_string()
        )));
        assert!(!ureq_error_is_deterministic_pre_send(
            &ureq::Error::HostNotFound
        ));
        assert!(!ureq_error_is_deterministic_pre_send(
            &ureq::Error::ConnectionFailed
        ));
    }

    #[test]
    fn send_failures_classify_by_phase_not_shape_alone() {
        // The shared classifier every executor uses, with a
        // PUT's io kind: (pre_send, kind, retry, ambiguous).
        let classify = |error: &ureq::Error| {
            let c = classify_send_error(error, ErrorKind::ServerError, "https://example.com/x");
            (ureq_error_is_pre_send(error), c.kind, c.retry, c.ambiguous)
        };
        let io =
            |kind: std::io::ErrorKind| ureq::Error::Io(std::io::Error::new(kind, "io failure"));
        use std::io::ErrorKind as IoKind;

        // A handshake-phase io failure is a TLS failure:
        // pre-send, never retried, never ambiguous — in every
        // shape the handshake produces.
        for kind in [
            IoKind::InvalidData,
            IoKind::UnexpectedEof,
            IoKind::ConnectionReset,
            IoKind::ConnectionAborted,
            IoKind::BrokenPipe,
        ] {
            assert_eq!(
                classify(&tls_phase_error(io(kind))),
                (true, ErrorKind::TlsError, SendRetry::Immediate, false),
                "handshake {kind:?}"
            );
        }
        // The same kinds after connect, or in the connect phase
        // of a plain connection (a proxy closing mid-negotiation),
        // are network failures that retry; only the post-send
        // shape is ambiguous.
        assert_eq!(
            classify(&io(IoKind::InvalidData)),
            (false, ErrorKind::ServerError, SendRetry::Immediate, true)
        );
        // The same shape with a read's io kind is still a
        // server error: malformed HTTP framing from the server
        // is not a transient network failure.
        let read_classify = classify_send_error(
            &io(IoKind::InvalidData),
            ErrorKind::NetworkError,
            "https://example.com/x",
        );
        assert_eq!(read_classify.kind, ErrorKind::ServerError);
        assert_eq!(read_classify.retry, SendRetry::Immediate);
        assert_eq!(
            classify(&connect_phase_error(io(IoKind::UnexpectedEof))),
            (true, ErrorKind::ServerError, SendRetry::Retry, false)
        );
        // Plain connect kinds stay network failures: they fail
        // before TLS starts. A firewall-denied connect is
        // pre-send by kind alone too.
        for kind in [
            IoKind::ConnectionRefused,
            IoKind::PermissionDenied,
            IoKind::HostUnreachable,
            IoKind::NetworkUnreachable,
            IoKind::NetworkDown,
            IoKind::AddrNotAvailable,
        ] {
            assert_eq!(
                classify(&connect_phase_error(io(kind))),
                (true, ErrorKind::ServerError, SendRetry::Retry, false),
                "connect {kind:?}"
            );
            assert_eq!(
                classify(&io(kind)),
                (true, ErrorKind::ServerError, SendRetry::Retry, false),
                "unmarked connect {kind:?}"
            );
        }
        // Proxy-negotiation shapes never reach the TLS
        // connector and are not TLS failures.
        for kind in [IoKind::Other, IoKind::InvalidInput] {
            assert_eq!(
                classify(&connect_phase_error(io(kind))),
                (true, ErrorKind::ServerError, SendRetry::Retry, false),
                "proxy {kind:?}"
            );
        }
        // Timeouts: resolve/connect phases and phase-marked
        // global deadlines are pre-send and never ambiguous;
        // later phases and unmarked global deadlines are sent.
        for error in [
            ureq::Error::Timeout(ureq::Timeout::Resolve),
            ureq::Error::Timeout(ureq::Timeout::Connect),
            connect_phase_error(ureq::Error::Timeout(ureq::Timeout::Global)),
            resolve_phase_error(ureq::Error::Timeout(ureq::Timeout::Global)),
            // A stalled handshake surfaces as io TimedOut: still
            // a pre-send timeout, not a TLS failure.
            tls_phase_error(io(IoKind::TimedOut)),
            tls_phase_error(ureq::Error::Timeout(ureq::Timeout::Connect)),
            connect_phase_error(io(IoKind::TimedOut)),
        ] {
            assert_eq!(
                classify(&error),
                (true, ErrorKind::Timeout, SendRetry::TimeoutPolicy, false)
            );
        }
        for error in [
            ureq::Error::Timeout(ureq::Timeout::PerRead),
            ureq::Error::Timeout(ureq::Timeout::Global),
            ureq::Error::Timeout(ureq::Timeout::RecvResponse),
        ] {
            assert_eq!(
                classify(&error),
                (false, ErrorKind::Timeout, SendRetry::TimeoutPolicy, true)
            );
        }
        // Deterministic refusals return at once, marked or not;
        // transient pre-send failures keep the retry budget.
        assert_eq!(
            classify(&ureq::Error::BadUri("bad".to_string())),
            (true, ErrorKind::InvalidInput, SendRetry::Immediate, false)
        );
        assert_eq!(
            classify(&resolve_phase_error(ureq::Error::BadUri("bad".to_string()))),
            (true, ErrorKind::InvalidInput, SendRetry::Immediate, false)
        );
        assert_eq!(
            classify(&ureq::Error::TlsRequired),
            (true, ErrorKind::TlsError, SendRetry::Immediate, false)
        );
        assert_eq!(
            classify(&ureq::Error::HostNotFound),
            (true, ErrorKind::NetworkError, SendRetry::Retry, false)
        );
        assert_eq!(
            classify(&connect_phase_error(ureq::Error::ConnectProxyFailed(
                "no".to_string(),
            ))),
            (true, ErrorKind::NetworkError, SendRetry::Retry, false)
        );
        // A protocol error inside connect (a CONNECT proxy
        // speaking garbage) is pre-send and not ambiguous; the
        // same shape after sending is ambiguous.
        assert_eq!(
            classify(&ureq::Error::LargeResponseHeader(1, 2)),
            (false, ErrorKind::ServerError, SendRetry::Retry, true)
        );
        // Messages survive classification: the handshake io
        // message under the TLS prefix, the io message as-is,
        // and the timeout naming the sanitized URL.
        let handshake = classify_send_error(
            &tls_phase_error(ureq::Error::Io(std::io::Error::new(
                IoKind::InvalidData,
                "received corrupt message",
            ))),
            ErrorKind::NetworkError,
            "https://example.com/x",
        );
        assert_eq!(handshake.message, "TLS error: received corrupt message");
        assert_eq!(handshake.label, "TLS error");
        let denied = classify_send_error(
            &io(IoKind::PermissionDenied),
            ErrorKind::NetworkError,
            "https://example.com/x",
        );
        assert_eq!(denied.message, "io failure");
        let timeout = classify_send_error(
            &ureq::Error::Timeout(ureq::Timeout::Connect),
            ErrorKind::NetworkError,
            "https://example.com/x?token=secret",
        );
        assert!(
            timeout.message.contains("example.com"),
            "timeout names the URL: {}",
            timeout.message
        );
        assert!(
            !timeout.message.contains("secret"),
            "timeout URL is sanitized: {}",
            timeout.message
        );
    }

    #[test]
    fn caller_side_http_errors_record_in_the_global_counters() {
        // Errors raised around the executors count once per call:
        // the capped read's cap validation and the event
        // stream's transport guard. Deltas of at least, like the
        // wiring pin above: other tests record in parallel.
        let before = metrics::snapshot();
        let client = UreqClient::with_auth_and_proxy(Timeout::default(), None, None).unwrap();
        let err = client
            .get_bytes_with_headers("http://127.0.0.1/", &Credentials::None, &[], 0)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let guarded = UreqClient::with_auth_and_proxy(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Basic {
                username: "user".to_string(),
                password: "pass".into(),
            }))),
            None,
        )
        .unwrap();
        let err = match guarded
            .get_event_stream("http://example.com/feed", std::time::Duration::from_secs(5))
        {
            Ok(_) => panic!("the guard should refuse cleartext credentials"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let after = metrics::snapshot();
        assert!(
            after.http_errors >= before.http_errors + 2,
            "errors {} -> {}",
            before.http_errors,
            after.http_errors
        );
    }

    #[test]
    fn default_timeout_is_bounded() {
        let t = Timeout::default();
        assert!(t.connect.as_secs() > 0);
        assert!(t.read.as_secs() > 0);
        assert!(t.total.as_secs() > 0);
        // The total deadline must exceed a single read: a slow drip
        // that keeps resetting the per-read timeout still has to end,
        // but a healthy read must never hit the global deadline first.
        assert!(t.total > t.read);
    }

    #[test]
    fn timeout_new_rejects_invalid() {
        assert!(
            Timeout::new(
                Duration::ZERO,
                Duration::from_secs(30),
                Duration::from_secs(60)
            )
            .is_err()
        );
        assert!(
            Timeout::new(
                Duration::from_secs(10),
                Duration::ZERO,
                Duration::from_secs(60)
            )
            .is_err()
        );
        assert!(
            Timeout::new(
                Duration::from_secs(10),
                Duration::from_secs(30),
                Duration::ZERO
            )
            .is_err()
        );
        // Total must exceed a single read.
        assert!(
            Timeout::new(
                Duration::from_secs(10),
                Duration::from_secs(30),
                Duration::from_secs(30)
            )
            .is_err()
        );
        assert!(
            Timeout::new(
                Duration::from_secs(10),
                Duration::from_secs(30),
                Duration::from_secs(60)
            )
            .is_ok()
        );
        assert!(Timeout::default().validate().is_ok());
    }

    #[test]
    fn client_rejects_invalid_timeout() {
        let bad = Timeout {
            connect: Duration::ZERO,
            read: Duration::from_secs(30),
            total: Duration::from_secs(60),
        };
        assert!(UreqClient::new(bad).is_err());
        assert!(UreqClient::with_auth(Timeout::default(), None).is_ok());
    }

    #[test]
    fn event_stream_content_type_is_case_insensitive() {
        // The media type is case-insensitive, and parameters
        // follow it: `Text/Event-Stream` and
        // `text/event-stream; charset=utf-8` both open the stream.
        use std::io::BufRead;
        let client = UreqClient::new(Timeout::default()).unwrap();
        for content_type in ["Text/Event-Stream", "TEXT/EVENT-STREAM; charset=utf-8"] {
            let body = "data: {}\n\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: {content_type}\r\nConnection: close\r\n\r\n{body}",
                body.len(),
            );
            let server = LoopbackServer::serve_raw(response.into_bytes());
            let mut stream = client
                .get_event_stream(&server.url(), std::time::Duration::from_secs(5))
                .unwrap_or_else(|err| panic!("{content_type} should open the stream: {err}"));
            let mut line = String::new();
            stream.read_line(&mut line).unwrap();
            assert!(line.starts_with("data:"), "stream read {line:?}");
            drop(stream);
            let _ = server.request();
        }
    }

    #[test]
    fn event_stream_rejects_a_wrong_content_type() {
        let client = UreqClient::new(Timeout::default()).unwrap();
        let body = "data: {}\n\n";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{body}",
            body.len(),
        );
        let server = LoopbackServer::serve_raw(response.into_bytes());
        // Box<dyn BufRead> is not Debug, so no unwrap_err: match.
        let err = match client.get_event_stream(&server.url(), std::time::Duration::from_secs(5)) {
            Ok(_) => panic!("a wrong content type should refuse the stream"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::ServerError);
        let _ = server.request();
    }

    #[test]
    fn event_stream_rate_limited_maps_to_rate_limited() {
        // A 429 on the event feed is the server throttling, not
        // failing: it maps to RateLimited like every other
        // transport path, so a caller that backs off on
        // RateLimited does so here too — and the status rides
        // along for the retry-after handling.
        let client = UreqClient::new(Timeout::default()).unwrap();
        let response =
            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let server = LoopbackServer::serve_raw(response.as_bytes().to_vec());
        // Box<dyn BufRead> is not Debug, so no unwrap_err: match.
        let err = match client.get_event_stream(&server.url(), std::time::Duration::from_secs(5)) {
            Ok(_) => panic!("a 429 event feed must refuse the stream"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::RateLimited);
        assert_eq!(err.status(), Some(429));
        let _ = server.request();
    }

    #[test]
    fn event_stream_refuses_userinfo_over_http() {
        // The transport guard runs before any connect: a userinfo
        // http URL is refused without touching the network.
        let client = UreqClient::new(Timeout::default()).unwrap();
        // Box<dyn BufRead> is not Debug, so no unwrap_err: match.
        let err = match client.get_event_stream(
            "http://user:secret@example.com/events",
            std::time::Duration::from_secs(5),
        ) {
            Ok(_) => panic!("a userinfo http URL should be refused"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn body_at_the_cap_is_accepted() {
        let data = vec![b'a'; MAX_BODY_BYTES];
        let body = read_body_bytes_capped(std::io::Cursor::new(data)).unwrap();
        assert_eq!(body.len(), MAX_BODY_BYTES);
    }

    #[test]
    fn body_over_the_cap_is_rejected() {
        let data = vec![b'a'; MAX_BODY_BYTES + 1];
        let err = read_body_bytes_capped(std::io::Cursor::new(data)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn body_cap_is_100_mib() {
        // The cap covers the largest build-results matrix in the
        // distribution (openSUSE:Factory, ~32 MiB) with headroom,
        // and large devel projects (devel:languages:python:backports,
        // ~15 MiB). A smaller cap fails those reads; a larger one
        // only grows what a hostile server can make geectl hold.
        assert_eq!(MAX_BODY_BYTES, 100 * 1024 * 1024);
    }

    #[test]
    fn body_the_size_of_a_large_matrix_is_accepted() {
        // A body the size of a large build-results matrix
        // (devel:languages:python:backports, ~15 MiB) is accepted:
        // it exceeded the old 10 MiB cap, so those reads failed.
        let data = vec![b'a'; 15 * 1024 * 1024];
        let body = read_body_bytes_capped(std::io::Cursor::new(data)).unwrap();
        assert_eq!(body.len(), 15 * 1024 * 1024);
    }

    #[test]
    fn get_to_file_streams_a_body_over_the_cap_to_disk() {
        // A body over the cap streams to disk through `get_to_file`:
        // the bytes land whole, and the returned count is the file's
        // length.
        let data = vec![b'a'; MAX_BODY_BYTES + 1];
        let client = UreqClient::new(Timeout::default()).unwrap();
        let (port, server) = serve_bytes_once(data.clone());
        let url = format!("http://127.0.0.1:{port}/pkg.rpm");
        let path =
            crate::env::temp_dir().join(format!("geectl-get-to-file-{}.rpm", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let written = client.get_to_file(&url, &Credentials::None, &path).unwrap();
        assert_eq!(written, data.len() as u64);
        assert_eq!(std::fs::read(&path).unwrap(), data);
        let _ = std::fs::remove_file(&path);
        server.join().expect("server thread");
    }

    #[test]
    fn get_to_file_does_not_refuse_text_charset_response() {
        // The charset guard is scoped to the capped read: the
        // file download returns the bytes as ureq yields them
        // instead of refusing. What those bytes are depends on
        // the build — with ureq's `charset` feature off they are
        // the original bytes, with it on they are the transcoded
        // bytes — so the test accepts either form, and fails on
        // anything else (a refusal, a truncation, mojibake).
        let response = raw_response(
            "200 OK",
            &[
                ("Content-Length", "4"),
                ("Content-Type", "text/plain; charset=iso-8859-1"),
            ],
            b"d\xe9j\xe0",
        );
        let server = LoopbackServer::serve_raw(response);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let path = crate::env::temp_dir().join(format!(
            "geectl-get-to-file-charset-{}.txt",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let written = client
            .get_to_file(&server.url(), &Credentials::None, &path)
            .unwrap();
        assert!(
            written == 4 || written == 6,
            "the file is written, not refused: {written} bytes"
        );
        let bytes = std::fs::read(&path).unwrap();
        assert!(
            bytes == b"d\xe9j\xe0" || bytes == "déjà".as_bytes(),
            "the file holds the original or the transcoded text: {bytes:?}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = server.request();
    }

    #[test]
    fn get_to_file_refuses_a_pre_existing_destination() {
        // The destination is created exclusively: a pre-existing file
        // is an `AlreadyExists` error, and its contents are left
        // intact.
        let data = vec![b'a'; MAX_BODY_BYTES + 1];
        let client = UreqClient::new(Timeout::default()).unwrap();
        let (port, server) = serve_bytes_once(data);
        let url = format!("http://127.0.0.1:{port}/pkg.rpm");
        let path = crate::env::temp_dir().join(format!(
            "geectl-get-to-file-exists-{}.rpm",
            std::process::id()
        ));
        std::fs::write(&path, b"existing").unwrap();
        let err = client
            .get_to_file(&url, &Credentials::None, &path)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"existing");
        let _ = std::fs::remove_file(&path);
        server.join().expect("server thread");
    }

    #[test]
    fn get_to_file_capped_bounds_the_stream_by_the_cap() {
        // A chunked body declares no length to pre-check: the
        // cap still bounds the stream, the partial file holds
        // at most the cap, and the failure is the typed kind.
        let client = UreqClient::new(Timeout::default()).unwrap();
        let response = raw_chunked_response(
            "200 OK",
            &[("Transfer-Encoding", "chunked")],
            &vec![b'a'; 4096],
        );
        let server = LoopbackServer::serve_raw(response);
        let path = crate::env::temp_dir().join(format!(
            "geectl-get-to-file-capped-{}.rpm",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let err = client
            .get_to_file_capped(&server.url(), &Credentials::None, &path, 1024)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
        assert!(
            std::fs::metadata(&path).unwrap().len() <= 1024,
            "the partial file is bounded by the cap"
        );
        let _ = std::fs::remove_file(&path);
        let _ = server.request();
        // A declared length over the cap fails before the file
        // is created.
        let response = raw_response("200 OK", &[("Content-Length", "4096")], &vec![b'a'; 4096]);
        let server = LoopbackServer::serve_raw(response);
        let err = client
            .get_to_file_capped(&server.url(), &Credentials::None, &path, 1024)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
        assert!(
            !path.exists(),
            "no file is created for a declared over-cap body"
        );
        let _ = server.request();
        // A body at the cap downloads whole.
        let response = raw_response("200 OK", &[("Content-Length", "1024")], &vec![b'a'; 1024]);
        let server = LoopbackServer::serve_raw(response);
        let written = client
            .get_to_file_capped(&server.url(), &Credentials::None, &path, 1024)
            .unwrap();
        assert_eq!(written, 1024);
        assert_eq!(std::fs::read(&path).unwrap(), vec![b'a'; 1024]);
        let _ = std::fs::remove_file(&path);
        let _ = server.request();
    }

    #[test]
    fn download_io_error_maps_each_phase() {
        // The mapping the streaming download relies on, pinned
        // without a failing disk: create names the file and
        // distinguishes an existing destination, read separates
        // timeouts from the network, write and sync blame the disk.
        let path = std::path::Path::new("/tmp/foo.rpm");
        let err = download_io_error(
            DownloadIoPhase::Create,
            path,
            &std::io::Error::from(std::io::ErrorKind::AlreadyExists),
        );
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(
            err.context
                .contains("cannot create download file /tmp/foo.rpm")
        );
        let err = download_io_error(
            DownloadIoPhase::Create,
            path,
            &std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        );
        assert_eq!(err.kind(), ErrorKind::InternalError);
        let err = download_io_error(
            DownloadIoPhase::Read,
            path,
            &std::io::Error::from(std::io::ErrorKind::TimedOut),
        );
        assert_eq!(err.kind(), ErrorKind::Timeout);
        // Malformed framing from the server is a server error
        // in both body mappers, in the wrapped shape ureq
        // actually delivers it.
        let malformed = || {
            ureq::Error::Decompress(
                "gzip",
                std::io::Error::from(std::io::ErrorKind::InvalidData),
            )
            .into_io()
        };
        let err = download_io_error(DownloadIoPhase::Read, path, &malformed());
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(body_read_error(malformed()).kind(), ErrorKind::ServerError);
        assert_eq!(
            body_read_error(std::io::Error::from(std::io::ErrorKind::ConnectionReset)).kind(),
            ErrorKind::NetworkError
        );
        let err = download_io_error(
            DownloadIoPhase::Read,
            path,
            &std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof"),
        );
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert!(
            err.context
                .contains("cannot read download body for /tmp/foo.rpm")
        );
        let err = download_io_error(
            DownloadIoPhase::Write,
            path,
            &std::io::Error::from(std::io::ErrorKind::StorageFull),
        );
        assert_eq!(err.kind(), ErrorKind::InternalError);
        assert!(
            err.context
                .contains("cannot write download file /tmp/foo.rpm")
        );
        let err = download_io_error(
            DownloadIoPhase::Sync,
            path,
            &std::io::Error::from(std::io::ErrorKind::Other),
        );
        assert_eq!(err.kind(), ErrorKind::InternalError);
        assert!(
            err.context
                .contains("cannot sync download file /tmp/foo.rpm")
        );
    }

    #[test]
    fn get_to_file_retries_a_severed_download_and_restarts() {
        // First attempt sends half the body then drops the
        // connection; the retry re-downloads from byte zero. The
        // halves differ, so the content pins the order: a resume
        // that appended the re-download to the partial and
        // truncated to length would repeat the first half.
        let mut body = vec![b'a'; 100 * 1024];
        body.extend_from_slice(&vec![b'b'; 100 * 1024]);
        let (port, count, server) = serve_download(body.clone(), DownloadBehavior::SeverOnce);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/pkg.rpm");
        let path = crate::env::temp_dir().join(format!(
            "geectl-get-to-file-sever-{}.rpm",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let written = client.get_to_file(&url, &Credentials::None, &path).unwrap();
        assert_eq!(written, body.len() as u64);
        assert_eq!(std::fs::read(&path).unwrap(), body);
        let _ = std::fs::remove_file(&path);
        server.join().expect("server thread");
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn get_to_file_retries_a_stalled_download() {
        // First attempt stalls mid-body past the read timeout; the
        // retry downloads the whole body.
        let body = vec![b'b'; 200 * 1024];
        let (port, count, server) = serve_download(body.clone(), DownloadBehavior::StallOnce);
        let timeout = Timeout::new(
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        let client = UreqClient::new(timeout).unwrap();
        let url = format!("http://127.0.0.1:{port}/pkg.rpm");
        let path = crate::env::temp_dir().join(format!(
            "geectl-get-to-file-stall-{}.rpm",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let written = client.get_to_file(&url, &Credentials::None, &path).unwrap();
        assert_eq!(written, body.len() as u64);
        assert_eq!(std::fs::read(&path).unwrap(), body);
        let _ = std::fs::remove_file(&path);
        server.join().expect("server thread");
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn get_to_file_severed_download_stops_after_the_retry_budget() {
        // A server that severs every attempt: exactly 1 + 3
        // attempts, then the network error — the retry budget is
        // shared with the call-stage retries, not a second budget.
        let body = vec![b'b'; 200 * 1024];
        let (port, count, server) = serve_download(body, DownloadBehavior::SeverAlways);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/pkg.rpm");
        let path = crate::env::temp_dir().join(format!(
            "geectl-get-to-file-sever-budget-{}.rpm",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let err = client
            .get_to_file(&url, &Credentials::None, &path)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        // The final failure leaves the partial file for the caller.
        assert!(path.exists());
        let _ = std::fs::remove_file(&path);
        server.join().expect("server thread");
        assert_eq!(count.load(Ordering::SeqCst), RETRY_POLICY.max_retries + 1);
    }

    #[test]
    fn get_to_file_stalled_download_fails_as_a_timeout() {
        // A server that stalls every attempt: the budget runs out
        // on a Timeout, not a NetworkError — a stalled transfer is
        // distinguishable from a severed one.
        let body = vec![b'b'; 200 * 1024];
        let (port, count, server) = serve_download(body, DownloadBehavior::StallAlways);
        let timeout = Timeout::new(
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        let client = UreqClient::new(timeout).unwrap();
        let url = format!("http://127.0.0.1:{port}/pkg.rpm");
        let path = crate::env::temp_dir().join(format!(
            "geectl-get-to-file-stall-budget-{}.rpm",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let err = client
            .get_to_file(&url, &Credentials::None, &path)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
        let _ = std::fs::remove_file(&path);
        server.join().expect("server thread");
        assert_eq!(count.load(Ordering::SeqCst), RETRY_POLICY.max_retries + 1);
    }

    #[test]
    fn get_with_a_server_that_never_answers_fails_as_a_timeout() {
        // A server that accepts the connection and then never
        // sends response headers must fail as a Timeout within the
        // configured bounds, not hang the caller. The read timeout
        // bounds the wait for headers, the way the per-read timeout
        // bounds the body: a stalled header wait is a stalled
        // transfer, not a slow one. The bound is the configured
        // total (5s here) plus headroom — not the total times the
        // retry budget: a timeout is terminal, so a stalled server
        // must not cost four attempts' worth of waiting.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
        let port = listener.local_addr().expect("local addr").port();
        let server = crate::env::spawn_thread(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_nonblocking(false);
            // Hold the connection open past the client's budget
            // without sending anything: the client must time out
            // on its own.
            use std::io::Read;
            let mut buf = [0u8; 4096];
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
            let _ = stream.read(&mut buf);
            std::thread::sleep(std::time::Duration::from_secs(15));
        });
        let timeout = Timeout::new(
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        let client = UreqClient::new(timeout).unwrap();
        let started = std::time::Instant::now();
        let err = client
            .get_with(
                &format!("http://127.0.0.1:{port}/api/v1/repos/o/r/pulls/1"),
                &Credentials::None,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "a stalled header wait must fail within one timeout budget, took {:?}",
            started.elapsed()
        );
        let _ = server.join();
    }

    #[test]
    fn over_cap_body_read_is_not_retried() {
        // An over-cap body fails as a ServerError on the first
        // attempt: retrying it would return the same body.
        let body = vec![b'a'; MAX_BODY_BYTES + 1];
        let (port, count, server) = serve_download(body, DownloadBehavior::AlwaysOk);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/pkg.rpm");
        let err = client.get_bytes(&url, &Credentials::None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        server.join().expect("server thread");
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn capped_body_read_refuses_over_the_caller_cap() {
        // The bounded read pulls at most cap + 1 bytes: a body at
        // the cap reads, a body one byte over refuses with the
        // typed kind instead of filling memory.
        let at_cap = std::io::Cursor::new(vec![b'a'; 8]);
        assert_eq!(
            read_body_bytes_capped_at(at_cap, 8, ErrorKind::ContentTooLarge).unwrap(),
            vec![b'a'; 8]
        );
        let over_cap = std::io::Cursor::new(vec![b'a'; 9]);
        let err = read_body_bytes_capped_at(over_cap, 8, ErrorKind::ContentTooLarge).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
    }

    #[test]
    fn get_bytes_capped_refuses_over_the_caller_cap_at_read_time() {
        // The plain capped byte read: a body at the cap reads
        // whole, a body over it refuses with the typed kind on
        // the first attempt — no range is negotiated and the
        // over-cap body is not downloaded again.
        let body = vec![b'a'; 9];
        let (port, count, server) = serve_download(body, DownloadBehavior::AlwaysOk);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/blob.json");
        let err = client
            .get_bytes_capped(&url, &Credentials::None, 8)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
        server.join().expect("server thread");
        assert_eq!(count.load(Ordering::SeqCst), 1);

        let body = vec![b'a'; 8];
        let (port, _count, server) = serve_download(body, DownloadBehavior::AlwaysOk);
        let url = format!("http://127.0.0.1:{port}/blob.json");
        assert_eq!(
            client
                .get_bytes_capped(&url, &Credentials::None, 8)
                .unwrap(),
            vec![b'a'; 8]
        );
        server.join().expect("server thread");
    }

    #[test]
    fn get_bytes_capped_refuses_an_out_of_range_cap_without_http() {
        // A zero cap and a cap past the transport limit are
        // caller errors, refused before any request: the
        // loopback URL has no server behind it, so a sent
        // request would fail as a network error instead.
        let client = UreqClient::new(Timeout::default()).unwrap();
        for cap in [0, MAX_BODY_BYTES + 1, usize::MAX] {
            let err = client
                .get_bytes_capped("http://127.0.0.1/blob.json", &Credentials::None, cap)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "cap {cap}");
        }
    }

    #[test]
    fn stream_chunk_cap_check_cannot_overflow() {
        // The streamed cap check at its edges: a chunk landing
        // exactly on the cap passes, one byte past it refuses,
        // and a cap at `u64::MAX` refuses nothing instead of
        // wrapping the sum.
        assert!(!stream_chunk_exceeds_cap(8, 0, 8));
        assert!(!stream_chunk_exceeds_cap(0, 8, 8));
        assert!(stream_chunk_exceeds_cap(8, 1, 8));
        assert!(stream_chunk_exceeds_cap(0, 9, 8));
        assert!(!stream_chunk_exceeds_cap(u64::MAX - 8, 8, u64::MAX));
        assert!(stream_chunk_exceeds_cap(u64::MAX, 1, u64::MAX));
    }

    #[test]
    fn ranged_body_read_refuses_over_the_caller_cap() {
        // A ranged read over the cap fails with ContentTooLarge on
        // the first attempt: retrying it would return the same body.
        let body = vec![b'a'; 9];
        let (port, count, server) = serve_download(body, DownloadBehavior::AlwaysOk);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/pkg.spec");
        let err = client
            .get_bytes_with_headers(&url, &Credentials::None, &[("Range", "bytes=0-8")], 8)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
        server.join().expect("server thread");
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn ranged_body_read_rejects_an_unbounded_cap() {
        // The cap is validated before any request is made: a cap
        // past the transport limit — and `usize::MAX`, which would
        // overflow the `+ 1` in the capped read — refuse as invalid
        // input instead of issuing a request.
        let server = LoopbackServer::serve("hello");
        let client = UreqClient::new(Timeout::default()).unwrap();
        let err = client
            .get_bytes_with_headers(
                &server.url(),
                &Credentials::None,
                &[("Range", "bytes=0-4")],
                MAX_BODY_BYTES + 1,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = client
            .get_bytes_with_headers(
                &server.url(),
                &Credentials::None,
                &[("Range", "bytes=0-4")],
                usize::MAX,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn ranged_body_read_returns_bytes_at_the_cap() {
        // A body exactly at the cap reads whole: the refusal fires
        // only past the cap, not on it.
        let body = vec![b'a'; 8];
        let (port, _count, server) = serve_download(body, DownloadBehavior::AlwaysOk);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/pkg.spec");
        let bytes = client
            .get_bytes_with_headers(&url, &Credentials::None, &[("Range", "bytes=0-8")], 8)
            .unwrap();
        assert_eq!(bytes, vec![b'a'; 8]);
        server.join().expect("server thread");
    }

    #[test]
    fn ranged_body_read_sends_the_range_header() {
        // The ranged read carries the Range header the caller
        // asked for: the server sees the range, the client bounds
        // the read either way.
        let server = LoopbackServer::serve("hello");
        let client = UreqClient::new(Timeout::default()).unwrap();
        let bytes = client
            .get_bytes_with_headers(
                &server.url(),
                &Credentials::None,
                &[("Range", "bytes=0-4")],
                5,
            )
            .unwrap();
        assert_eq!(bytes, b"hello");
        let request = server.request().expect("server recorded the request");
        assert!(
            request.to_ascii_lowercase().contains("range: bytes=0-4"),
            "recorded request carries the Range header: {request}"
        );
    }

    #[test]
    fn content_range_parses_whole_and_unsatisfied() {
        // `bytes <first>-<last>/<total>` and `bytes */<total>` both
        // parse; a `*` total or anything malformed is unusable — the
        // whole-file contract cannot be checked without a total.
        // The unit is case-insensitive, and a satisfied range must
        // be coherent (`last < total`) before its total is trusted.
        assert_eq!(parse_content_range("bytes 0-7/8"), Some((Some((0, 7)), 8)));
        assert_eq!(parse_content_range("BYTES 0-7/8"), Some((Some((0, 7)), 8)));
        assert_eq!(parse_content_range("Bytes 0-7/8"), Some((Some((0, 7)), 8)));
        assert_eq!(parse_content_range("bytes */0"), Some((None, 0)));
        assert_eq!(parse_content_range("bytes */50"), Some((None, 50)));
        assert_eq!(parse_content_range("bytes 0-7/*"), None);
        assert_eq!(parse_content_range("bytes 7-3/8"), None);
        assert_eq!(parse_content_range("bytes 0-99/50"), None);
        assert_eq!(parse_content_range("bytes 0-7/7"), None);
        // A multi-byte prefix must not panic: byte 6 falls inside
        // a multi-byte char here, so the value is malformed, not
        // a slicing panic.
        assert_eq!(parse_content_range("\u{1F600}\u{20AC}0-7/8"), None);
        assert_eq!(parse_content_range("items 0-7/8"), None);
        assert_eq!(parse_content_range("bytes 0-7"), None);
        assert_eq!(parse_content_range("bytes 0-7/8 "), None);
        // A leading `+` is outside the range grammar (`1*DIGIT`):
        // `u64` parsing accepts it, so the digits check rejects it
        // — a `+8` total must not drive the size verdict, and a
        // `+0` total must not confirm an empty 416.
        assert_eq!(parse_content_range("bytes 0-7/+8"), None);
        assert_eq!(parse_content_range("bytes +0-7/8"), None);
        assert_eq!(parse_content_range("bytes 0-+7/8"), None);
        assert_eq!(parse_content_range("bytes */+0"), None);
        // Leading zeros are digits, so they still parse.
        assert_eq!(parse_content_range("bytes 0-7/08"), Some((Some((0, 7)), 8)));
    }

    /// A reader that counts the bytes pulled from it.
    struct CountingReader {
        inner: std::io::Cursor<Vec<u8>>,
        pulled: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl std::io::Read for CountingReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.pulled.fetch_add(n, Ordering::SeqCst);
            Ok(n)
        }
    }

    #[test]
    fn capped_body_read_stops_at_the_extra_byte() {
        // The capped read pulls at most cap + 1 bytes: the extra
        // byte is what distinguishes "at the cap" from "over the
        // cap", and the reader stops there instead of draining the
        // body. A body far over the cap still pulls exactly one
        // byte past it.
        let pulled = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reader = CountingReader {
            inner: std::io::Cursor::new(vec![b'a'; 100]),
            pulled: pulled.clone(),
        };
        let err = read_body_bytes_capped_at(reader, 8, ErrorKind::ContentTooLarge).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
        assert_eq!(pulled.load(Ordering::SeqCst), 9);
    }

    /// Serve one raw response to a ranged read and return the
    /// outcome with the recorded request.
    fn ranged_read_raw(
        response: Vec<u8>,
        cap: usize,
    ) -> (Result<Vec<u8>, GeectlError>, Option<String>) {
        let server = LoopbackServer::serve_raw(response);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let outcome = client.get_bytes_with_headers(
            &server.url(),
            &Credentials::None,
            &[("Range", "bytes=0-8")],
            cap,
        );
        (outcome, server.request())
    }

    /// One chunked raw HTTP response: status line, headers,
    /// `Connection: close`, then the body as a single chunk.
    fn raw_chunked_response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        raw_chunked_response_version("1.1", status, headers, body)
    }

    /// One chunked raw HTTP response on the given HTTP version.
    fn raw_chunked_response_version(
        version: &str,
        status: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Vec<u8> {
        let mut response = format!("HTTP/{version} {status}\r\n").into_bytes();
        for (name, value) in headers {
            response.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        response.extend_from_slice(b"Connection: close\r\n\r\n");
        response.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
        response.extend_from_slice(body);
        response.extend_from_slice(b"\r\n0\r\n\r\n");
        response
    }

    /// One raw HTTP response: status line, headers, `Connection:
    /// close`, then the body bytes.
    fn raw_response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        raw_response_version("1.1", status, headers, body)
    }

    /// One raw HTTP response on the given HTTP version.
    fn raw_response_version(
        version: &str,
        status: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Vec<u8> {
        let mut response = format!("HTTP/{version} {status}\r\n").into_bytes();
        for (name, value) in headers {
            response.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        response.extend_from_slice(b"Connection: close\r\n\r\n");
        response.extend_from_slice(body);
        response
    }

    #[test]
    fn ranged_206_whole_file_reads() {
        let body = b"abcdefgh";
        let response = raw_response(
            "206 Partial Content",
            &[("Content-Range", "bytes 0-7/8"), ("Content-Length", "8")],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        assert_eq!(outcome.unwrap(), body);
    }

    /// gzip of `abcdefgh` (28 bytes): the encoded form of an
    /// 8-byte file, so a `206` whose total describes the encoded
    /// representation is 28 bytes for 8 file bytes.
    const GZIPPED_ABCDEFGH: [u8; 28] = [
        31, 139, 8, 0, 0, 0, 0, 0, 0, 255, 75, 76, 74, 78, 73, 77, 75, 207, 0, 0, 80, 42, 239, 174,
        8, 0, 0, 0,
    ];

    #[test]
    fn ranged_206_gzip_encoded_response_is_a_server_error() {
        // The origin ignored the identity request and gzipped the
        // file: the total (28) describes the encoded bytes while
        // the body arriving is the 28 raw encoded bytes. Refusing
        // with ContentTooLarge would read the encoded total as the
        // file size; an encoded response is a server error — the
        // range metadata cannot be trusted on a representation the
        // client never asked for. The guard rejects it for its
        // coding, before the range is trusted at all.
        let response = raw_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-27/28"),
                ("Content-Length", "28"),
                ("Content-Encoding", "gzip"),
            ],
            &GZIPPED_ABCDEFGH,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("does not establish identity encoding"),
            "refusal names the identity proof: {err}"
        );
    }

    #[test]
    fn ranged_206_gzip_response_is_rejected_for_its_coding() {
        // The range, the total and the cap all coincide at 8, and
        // the wire body is the complete gzip stream — so the length
        // and coverage checks would both pass on the decoded bytes,
        // and only the identity guard can reject this response. A
        // truncated gzip stream would fail in the decoder instead,
        // so the test uses the complete coded body and asserts the
        // identity diagnostic: a generic ServerError would not
        // establish which check refused it.
        let response = raw_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Length", "28"),
                ("Content-Encoding", "gzip"),
            ],
            &GZIPPED_ABCDEFGH,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("does not establish identity encoding"),
            "refusal names the identity proof: {err}"
        );
    }

    #[test]
    fn ranged_206_chunked_truncated_gzip_stream_is_a_server_error() {
        // A coded chunked response is refused for its coding
        // before the body is read: the truncation never reaches
        // the decoder, so the failure is the identity proof, not
        // a network error.
        let truncated = &GZIPPED_ABCDEFGH[..20];
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Encoding", "gzip"),
                ("Transfer-Encoding", "chunked"),
            ],
            truncated,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("does not establish identity encoding"),
            "refusal names the identity proof: {err}"
        );
    }

    #[test]
    fn ranged_206_chunked_gzip_response_is_a_server_error() {
        // The origin ignored the identity request and gzipped the
        // file — and the range, the total and the cap all coincide
        // at 8, so the length and coverage checks would both pass
        // on the decoded bytes. Only the coding proof can reject
        // this response: ureq decodes the chunked body and strips
        // the encoding header, so no identity declaration survives
        // and the coding cannot be proved. A decoded byte count
        // does not establish that Content-Range describes the
        // returned representation.
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Encoding", "gzip"),
                ("Transfer-Encoding", "chunked"),
            ],
            &GZIPPED_ABCDEFGH,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("does not establish identity encoding"),
            "refusal names the identity proof: {err}"
        );
    }

    #[test]
    fn ranged_206_unknown_encoding_is_a_server_error() {
        // A coded response arrives with its encoding in place and
        // the body as encoded bytes: returning them would present
        // encoded bytes as the file.
        let body = b"abcdefgh";
        let response = raw_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Length", "8"),
                ("Content-Encoding", "deflate"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("does not establish identity encoding"),
            "refusal names the identity proof: {err}"
        );
    }

    #[test]
    fn ranged_206_second_encoding_field_is_not_ignored() {
        // The identity check inspects every encoding field: a
        // second field can carry the coding the first one hides.
        let body = b"abcdefgh";
        let response = raw_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Length", "8"),
                ("Content-Encoding", "identity"),
                ("Content-Encoding", "gzip"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("does not establish identity encoding"),
            "refusal names the identity proof: {err}"
        );
    }

    #[test]
    fn ranged_206_unreadable_encoding_is_a_server_error() {
        // A Content-Encoding value that cannot be read as text is
        // not identity: treating it as absent would accept a coded
        // body as the file.
        let body = b"abcdefgh";
        let response = raw_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Length", "8"),
                ("Content-Encoding", "\u{ff}"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("does not establish identity encoding"),
            "refusal names the identity proof: {err}"
        );
    }

    #[test]
    fn ranged_200_coded_response_is_a_server_error() {
        // No encoding is decoded, so a coded response arrives
        // with its encoding in place: the 200 fallback must refuse
        // coded bytes instead of returning them as the file.
        let body = b"hello";
        let response = raw_response(
            "200 OK",
            &[("Content-Length", "5"), ("Content-Encoding", "deflate")],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 5);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("does not establish identity encoding"),
            "refusal names the identity proof: {err}"
        );
    }

    #[test]
    fn ranged_200_gzip_response_is_a_server_error() {
        // The 200 fallback upholds the same identity-only rule as
        // the 206 path: a gzipped whole body is refused for its
        // coding, not returned as the file.
        let response = raw_response(
            "200 OK",
            &[("Content-Length", "28"), ("Content-Encoding", "gzip")],
            &GZIPPED_ABCDEFGH,
        );
        let (outcome, _) = ranged_read_raw(response, 28);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("does not establish identity encoding"),
            "refusal names the identity proof: {err}"
        );
    }

    #[test]
    fn ranged_200_chunked_gzip_response_is_a_server_error() {
        // The 200 fallback refuses a coded chunked response the
        // same way: the origin gzipped the whole body, ureq
        // decodes it and strips the encoding header, so the
        // decoded bytes fit the cap — but the recording transport
        // captured the gzip coding on the wire, and the guard
        // refuses on it. The decoded bytes are not the file bytes.
        let response = raw_chunked_response(
            "200 OK",
            &[
                ("Content-Encoding", "gzip"),
                ("Transfer-Encoding", "chunked"),
            ],
            &GZIPPED_ABCDEFGH,
        );
        let (outcome, _) = ranged_read_raw(response, 28);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("does not establish identity encoding"),
            "refusal names the identity proof: {err}"
        );
    }

    #[test]
    fn ranged_206_without_length_framing_is_a_server_error() {
        // A 206 with neither a Content-Length nor chunked framing
        // cannot prove it arrived as identity: in a build where a
        // downstream crate enables ureq's gzip feature, a coded
        // length-delimited response arrives exactly like this —
        // decoded, with both headers stripped — so the framing
        // proof refuses it instead of trusting the range on bytes
        // whose representation is unestablished.
        let body = b"abcdefgh";
        let response = raw_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Encoding", "identity"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("does not establish identity encoding"),
            "refusal names the identity proof: {err}"
        );
    }

    #[test]
    fn ranged_200_without_length_framing_is_a_server_error() {
        // The 200 fallback upholds the same framing proof as the
        // 206 path: a body with neither a Content-Length nor
        // chunked framing cannot prove it arrived as identity.
        let body = b"hello";
        let response = raw_response("200 OK", &[], body);
        let (outcome, _) = ranged_read_raw(response, 5);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("does not establish identity encoding"),
            "refusal names the identity proof: {err}"
        );
    }

    #[test]
    fn ranged_200_chunked_without_declaration_reads() {
        // An ordinary unencoded chunked response carries no
        // `Content-Encoding` field, and reads: the recording
        // transport captured the origin's coding on the wire, so
        // absence proves identity — a coded chunked response
        // would have recorded its coding and been refused.
        let body = b"hello";
        let response = raw_chunked_response("200 OK", &[("Transfer-Encoding", "chunked")], body);
        let (outcome, _) = ranged_read_raw(response, 5);
        assert_eq!(outcome.unwrap(), body);
    }

    #[test]
    fn ranged_200_chunked_identity_declaration_reads() {
        // The accept side of the chunked proof: a chunked 200
        // that explicitly declares identity reads, like the 206
        // accept path.
        let body = b"hello";
        let response = raw_chunked_response(
            "200 OK",
            &[
                ("Content-Encoding", "identity"),
                ("Transfer-Encoding", "chunked"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 5);
        assert_eq!(outcome.unwrap(), body);
    }

    #[test]
    fn ranged_200_chunked_leading_blank_lines_reads() {
        // The pinned HTTP parser skips blank lines before the
        // status line, and the recorder now does too: an ordinary
        // unencoded chunked response whose head starts with a
        // blank line reads, instead of refusing for the blank
        // line alone.
        let body = b"hello";
        let mut response = b"\r\n".to_vec();
        response.extend_from_slice(&raw_chunked_response(
            "200 OK",
            &[("Transfer-Encoding", "chunked")],
            body,
        ));
        let (outcome, _) = ranged_read_raw(response, 5);
        assert_eq!(outcome.unwrap(), body);
    }

    #[test]
    fn ranged_200_chunked_gzip_leading_blank_lines_is_a_server_error() {
        // The accept side above must not become a blanket accept:
        // a coded chunked response with leading blank lines is
        // still refused on its recorded coding.
        let mut response = b"\r\n".to_vec();
        response.extend_from_slice(&raw_chunked_response(
            "200 OK",
            &[
                ("Content-Encoding", "gzip"),
                ("Transfer-Encoding", "chunked"),
            ],
            &GZIPPED_ABCDEFGH,
        ));
        let (outcome, _) = ranged_read_raw(response, 28);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("does not establish identity encoding"),
            "refusal names the identity proof: {err}"
        );
    }

    #[test]
    fn ranged_retry_second_attempt_recording_governs() {
        // The first attempt records a gzip coding (a retryable
        // 503 with a coded chunked body); the retry connects
        // fresh and the second attempt's identity chunked response
        // records as identity and reads — the guard for the second
        // attempt sees the second attempt's recording, not the
        // first's. The reset is observed server-side: after the
        // server reads the second request, it captures the slot
        // before writing the second response head, so the
        // observation is synchronised with the server and no
        // polling thread can miss the empty slot. A missing reset
        // would carry the first attempt's gzip into the second
        // attempt's recording instead. The second response also
        // carries a leading blank line, so the retry and the
        // blank-line skip are covered together, not only by
        // composition.
        let first = raw_chunked_response(
            "503 Service Unavailable",
            &[
                ("Content-Encoding", "gzip"),
                ("Transfer-Encoding", "chunked"),
            ],
            &GZIPPED_ABCDEFGH,
        );
        let body = b"hello";
        let mut second = b"\r\n".to_vec();
        second.extend_from_slice(&raw_chunked_response(
            "200 OK",
            &[("Transfer-Encoding", "chunked")],
            body,
        ));
        let slot: Arc<Mutex<Option<OriginalCoding>>> = Arc::new(Mutex::new(None));
        let observations = Arc::new(Mutex::new(Vec::new()));
        let probe_slot = Arc::clone(&slot);
        let probe_observations = Arc::clone(&observations);
        let responses = vec![first, second];
        // Observe the retry: the probe fires once per connection,
        // and the connection serving the last response is the
        // retry, so the observed index follows the response list
        // instead of a hardcoded connection number.
        let retry_connection = responses.len() - 1;
        let probe: Arc<dyn Fn(usize) + Send + Sync> = Arc::new(move |n: usize| {
            if n == retry_connection {
                let state = probe_slot
                    .lock()
                    .unwrap()
                    .clone()
                    .map(|coding| coding.is_identity());
                probe_observations.lock().unwrap().push(state);
            }
        });
        let (port, count, shutdown, server) = serve_attempt_responses(responses, Some(probe));
        let url = format!("http://127.0.0.1:{port}/pkg.spec");
        let client = UreqClient::new(Timeout::default()).unwrap();
        let outcome = client.get_bytes_with_headers_on_slot(
            &url,
            &Credentials::None,
            &[("Range", "bytes=0-4")],
            5,
            Arc::clone(&slot),
        );
        // Stop and join the fixture before asserting anything:
        // a failing assertion must not leave the server running
        // until its idle timer fires.
        shutdown.store(true, Ordering::SeqCst);
        server.join().expect("server thread");
        assert_eq!(outcome.unwrap(), body);
        // The server's observation, taken after the second
        // request was read and before the second head was
        // written: the slot was empty, so the retry's transport
        // creation reset the first attempt's gzip.
        assert_eq!(
            *observations.lock().unwrap(),
            vec![None],
            "the slot empties on the retry"
        );
        // The second attempt's identity persists in the slot
        // after the call returns.
        assert_eq!(
            slot.lock()
                .unwrap()
                .clone()
                .map(|coding| coding.is_identity()),
            Some(true),
            "the second attempt's identity records after the reset"
        );
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn retry_fixture_ignores_a_partial_request() {
        // A request that never completes is not a request: the
        // fixture neither probes nor answers it. The client
        // sends half a GET head and goes away; the server
        // closes without writing, so the client reads EOF
        // instead of the scripted response, and the probe
        // never runs — it would record a slot state for a
        // request that never arrived.
        let response = raw_response("200 OK", &[("Content-Length", "5")], b"hello");
        let observations = Arc::new(Mutex::new(Vec::new()));
        let probe_observations = Arc::clone(&observations);
        let probe: Arc<dyn Fn(usize) + Send + Sync> = Arc::new(move |n: usize| {
            probe_observations.lock().unwrap().push(n);
        });
        let (port, count, shutdown, server) = serve_attempt_responses(vec![response], Some(probe));
        let mut client = std::net::TcpStream::connect(format!("127.0.0.1:{port}"))
            .expect("connect loopback server");
        {
            use std::io::Write;
            client
                .write_all(b"GET /pkg.spec HTTP/1.1\r\nHost: 127.0.0.1\r\n")
                .expect("write partial request");
            client
                .shutdown(std::net::Shutdown::Write)
                .expect("shutdown write");
        }
        let mut read = Vec::new();
        // Defer checking the read: an I/O failure must not
        // panic before teardown, or the server runs until
        // its idle timer fires.
        let read_result = {
            use std::io::Read;
            client.read_to_end(&mut read)
        };
        // Stop and join before asserting: a failing assertion
        // must not leave the server running until its idle
        // timer fires.
        shutdown.store(true, Ordering::SeqCst);
        server.join().expect("server thread");
        read_result.expect("read until the server closes");
        // The server closed without answering: no scripted
        // response bytes arrived.
        assert!(read.is_empty(), "a partial request gets no response");
        assert!(
            observations.lock().unwrap().is_empty(),
            "the probe never runs on a partial request"
        );
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn complete_get_checks_only_the_method() {
        // `read_request` only constructs `Complete` after
        // finding the header terminator, so the gate trusts
        // that and checks just the method: a complete GET
        // passes, a complete non-GET does not, and a partial
        // read never satisfies the gate even when it starts
        // with a full GET head. A `Complete` without the
        // terminator still passes — that state cannot arise
        // from `read_request`, it only pins the arm.
        let complete_get = RequestRead::Complete(b"GET /pkg.spec HTTP/1.1\r\n\r\n".to_vec());
        let complete_no_terminator = RequestRead::Complete(b"GET /pkg.spec HTTP/1.1".to_vec());
        let complete_post = RequestRead::Complete(b"POST /pkg.spec HTTP/1.1\r\n\r\n".to_vec());
        let partial_get = RequestRead::Partial(b"GET /pkg.spec HTTP/1.1\r\n\r\n".to_vec());
        assert!(complete_get.is_complete_get());
        assert!(complete_no_terminator.is_complete_get());
        assert!(!complete_post.is_complete_get());
        assert!(!partial_get.is_complete_get());
    }

    #[test]
    fn ranged_200_chunked_http10_is_a_server_error() {
        // ureq does not dechunk HTTP/1.0: a 1.0 response carrying
        // `Transfer-Encoding: chunked` is read close-delimited,
        // so its body is the raw chunk framing, not the file. The
        // guard refuses the framing before those bytes are
        // returned — the recording says identity, but the
        // transport never removed the chunks.
        let body = b"hello";
        let response = raw_chunked_response_version(
            "1.0",
            "200 OK",
            &[("Transfer-Encoding", "chunked")],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 5);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("transfer-encoding"),
            "refusal names the transfer-encoding: {err}"
        );
    }

    #[test]
    fn ranged_200_http10_content_length_reads() {
        // The version gate is chunked-only: an HTTP/1.0 response
        // with a matching Content-Length is length-delimited by
        // ureq and reads.
        let body = b"hello";
        let response = raw_response_version("1.0", "200 OK", &[("Content-Length", "5")], body);
        let (outcome, _) = ranged_read_raw(response, 5);
        assert_eq!(outcome.unwrap(), body);
    }

    #[test]
    fn ranged_206_chunked_whole_file_reads() {
        // A chunked identity response carries no Content-Length:
        // the body is validated against the range, not the
        // framing, so a whole-file chunked 206 reads.
        let body = b"abcdefgh";
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Encoding", "identity"),
                ("Transfer-Encoding", "chunked"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        assert_eq!(outcome.unwrap(), body);
    }

    #[test]
    fn ranged_206_conflicting_framing_is_a_server_error() {
        // A response carrying both a Content-Length and chunked
        // framing cannot prove its length either way: ureq gives
        // chunked precedence over the length, so the length is
        // not the framing — the conflict itself is refused.
        let body = b"abcdefgh";
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Length", "8"),
                ("Transfer-Encoding", "chunked"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("conflicting framing"),
            "refusal names the conflict: {err}"
        );
    }

    #[test]
    fn ranged_200_conflicting_framing_is_a_server_error() {
        // The 200 fallback refuses conflicting framing the same
        // way: a length the chunked reader ignores proves
        // nothing about the body.
        let body = b"hello";
        let response = raw_chunked_response(
            "200 OK",
            &[("Content-Length", "5"), ("Transfer-Encoding", "chunked")],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 5);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("conflicting framing"),
            "refusal names the conflict: {err}"
        );
    }

    #[test]
    fn ranged_200_duplicate_content_length_is_conflicting_framing() {
        // With chunked framing, the presence of any
        // `Content-Length` field is itself the conflict — even
        // two identical lengths, which ureq-proto accepts: the
        // chunked reader ignores the length either way, so a
        // duplicated field proves nothing and the response is
        // refused for the conflict, not for a parse failure.
        let body = b"hello";
        let response = raw_chunked_response(
            "200 OK",
            &[
                ("Content-Length", "5"),
                ("Content-Length", "5"),
                ("Transfer-Encoding", "chunked"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 5);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("conflicting framing"),
            "refusal names the conflict: {err}"
        );
    }

    #[test]
    fn ranged_206_duplicate_content_length_is_conflicting_framing() {
        // The 206 path refuses a duplicated length the same way:
        // the conflict is checked before the range is trusted,
        // so the duplicated field cannot bless the body.
        let body = b"abcdefgh";
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Length", "8"),
                ("Content-Length", "8"),
                ("Transfer-Encoding", "chunked"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("conflicting framing"),
            "refusal names the conflict: {err}"
        );
    }

    #[test]
    fn ranged_200_unparsable_content_length_is_conflicting_framing() {
        // An unparsable `Content-Length` beside chunked framing
        // is still a length claim: a comma-separated list in one
        // field parses in ureq-proto (identical elements) but to
        // no single length here, so a value check would miss it —
        // only its presence catches the conflict.
        let body = b"hello";
        let response = raw_chunked_response(
            "200 OK",
            &[("Content-Length", "5, 5"), ("Transfer-Encoding", "chunked")],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 5);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("conflicting framing"),
            "refusal names the conflict: {err}"
        );
    }

    #[test]
    fn ranged_206_unparsable_content_length_is_conflicting_framing() {
        // The 206 path refuses an unparsable length the same
        // way: the conflict is checked before the range is
        // trusted.
        let body = b"abcdefgh";
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Length", "8, 8"),
                ("Transfer-Encoding", "chunked"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("conflicting framing"),
            "refusal names the conflict: {err}"
        );
    }

    #[test]
    fn ranged_206_chunked_trailing_comma_transfer_encoding_reads() {
        // An empty Transfer-Encoding token carries no coding: a
        // trailing comma is ignored rather than refused as an
        // unsupported transfer coding. The fixture declares
        // identity, so the framing proof is satisfied and only
        // the empty token is under test.
        let body = b"abcdefgh";
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Encoding", "identity"),
                ("Transfer-Encoding", "chunked,"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        assert_eq!(outcome.unwrap(), body);
    }

    #[test]
    fn ranged_206_repeated_chunked_in_one_field_is_a_server_error() {
        // `chunked` may be applied only once: a second token in
        // the same field means the body was chunked twice, and
        // ureq dechunks only once, so the inner framing would
        // arrive as file content. The fixture declares identity,
        // so only the repetition is under test.
        let body = b"abcdefgh";
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Encoding", "identity"),
                ("Transfer-Encoding", "chunked, chunked"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("transfer-encoding"),
            "refusal names the transfer-encoding: {err}"
        );
    }

    #[test]
    fn ranged_206_repeated_chunked_across_fields_is_a_server_error() {
        // The same repetition across two `Transfer-Encoding`
        // fields: a second field can carry the coding the first
        // one hides, so both fields are inspected.
        let body = b"abcdefgh";
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Encoding", "identity"),
                ("Transfer-Encoding", "chunked"),
                ("Transfer-Encoding", "chunked"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("transfer-encoding"),
            "refusal names the transfer-encoding: {err}"
        );
    }

    #[test]
    fn ranged_206_repeated_chunked_mixed_case_is_a_server_error() {
        // Token matching is case-insensitive, so a differently
        // cased second token is the same repetition.
        let body = b"abcdefgh";
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Encoding", "identity"),
                ("Transfer-Encoding", "Chunked, CHUNKED"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("transfer-encoding"),
            "refusal names the transfer-encoding: {err}"
        );
    }

    #[test]
    fn ranged_206_unsupported_transfer_coding_is_a_server_error() {
        // A Transfer-Encoding list containing `chunked` does not
        // mean every transfer coding was removed: a `gzip`
        // coding in the same list would arrive as coded bytes,
        // since ureq decodes content codings, not transfer
        // codings.
        let body = b"abcdefgh";
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Transfer-Encoding", "gzip, chunked"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("transfer-encoding"),
            "refusal names the transfer-encoding: {err}"
        );
    }

    #[test]
    fn ranged_200_unsupported_transfer_coding_is_a_server_error() {
        // A lone unsupported transfer coding is refused even
        // without chunked framing: the body would arrive coded.
        let body = b"hello";
        let response = raw_response(
            "200 OK",
            &[("Content-Length", "5"), ("Transfer-Encoding", "deflate")],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 5);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("transfer-encoding"),
            "refusal names the transfer-encoding: {err}"
        );
    }

    #[test]
    fn ranged_206_chunked_gzip_range_over_encoded_body_is_a_server_error() {
        // The range over the encoded representation is refused
        // for its coding before the body is read: ureq decodes
        // the chunked body and strips the encoding header, so no
        // identity declaration survives — but the recording
        // transport captured the gzip coding on the wire, and the
        // guard refuses on it. The body-length check never runs —
        // a range over the encoded representation cannot reach
        // it on a coded chunked response.
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-27/28"),
                ("Content-Encoding", "gzip"),
                ("Transfer-Encoding", "chunked"),
            ],
            &GZIPPED_ABCDEFGH,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("does not establish identity encoding"),
            "refusal names the identity proof: {err}"
        );
    }

    #[test]
    fn ranged_200_text_charset_is_a_server_error() {
        // A text response with a non-UTF-8 charset would be
        // transcoded to UTF-8 by `Body::into_reader()` when
        // ureq's `charset` feature is enabled, so the bytes the
        // reader yields are not the wire bytes: the raw-byte path
        // refuses instead of returning transcoded bytes as the
        // file. The body carries a latin-1 byte that transcoding
        // would expand.
        let response = raw_response(
            "200 OK",
            &[
                ("Content-Length", "4"),
                ("Content-Type", "text/plain; charset=iso-8859-1"),
            ],
            b"d\xe9j\xe0",
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("charset"),
            "refusal names the charset: {err}"
        );
    }

    #[test]
    fn ranged_200_text_utf8_charset_reads_unchanged() {
        // A text response with a UTF-8 charset is not
        // transcoded: the bytes pass through unchanged, in both
        // builds.
        let body = "déjà".as_bytes();
        let response = raw_response(
            "200 OK",
            &[
                ("Content-Length", "6"),
                ("Content-Type", "text/plain; charset=utf-8"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        assert_eq!(outcome.unwrap(), body);
    }

    #[test]
    fn ranged_206_text_charset_is_a_server_error() {
        // The 206 path refuses a transcoding charset the same
        // way as the 200 fallback: the range cannot prove bytes
        // the reader may rewrite.
        let response = raw_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-3/4"),
                ("Content-Length", "4"),
                ("Content-Type", "text/plain; charset=windows-1252"),
            ],
            b"d\xe9j\xe0",
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("charset"),
            "refusal names the charset: {err}"
        );
    }

    #[test]
    fn transcoding_charset_trigger_cases() {
        // The trigger mirrors ureq 3.6.1's own parsing:
        // case-insensitive text mime, the last case-insensitive
        // `charset=` parameter (quoted values unquote), resolved
        // with `Encoding::for_label` against UTF-8. Non-text
        // bodies and UTF-8 charsets never transcode; any other
        // resolved charset refuses. Labels ureq itself resolves
        // to UTF-8 — unknown or a non-canonical UTF-8 alias —
        // pass through unchanged and are not refused.
        use ureq::http::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
        let mut headers = HeaderMap::new();
        assert_eq!(transcoding_charset(&headers), None);
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert_eq!(transcoding_charset(&headers), None);
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        assert_eq!(transcoding_charset(&headers), None);
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=UTF-8"),
        );
        assert_eq!(transcoding_charset(&headers), None);
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf8"),
        );
        assert_eq!(transcoding_charset(&headers), None);
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=unicode-1-1-utf-8"),
        );
        assert_eq!(transcoding_charset(&headers), None);
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=bogus"),
        );
        assert_eq!(transcoding_charset(&headers), None);
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=iso-8859-1"),
        );
        assert_eq!(transcoding_charset(&headers).as_deref(), Some("iso-8859-1"));
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream; charset=iso-8859-1"),
        );
        assert_eq!(transcoding_charset(&headers), None);
        // A quoted charset value is the unquoted label: ureq
        // transcodes it, so the guard refuses it.
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=\"windows-1252\""),
        );
        assert_eq!(
            transcoding_charset(&headers).as_deref(),
            Some("windows-1252")
        );
        // Mime and parameter-name case do not hide transcoding.
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("TEXT/PLAIN ; CHARSET=iso-8859-1"),
        );
        assert_eq!(transcoding_charset(&headers).as_deref(), Some("iso-8859-1"));
        // Whitespace before `=` is not a charset parameter in
        // ureq's parser, so it does not transcode.
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset =iso-8859-1"),
        );
        assert_eq!(transcoding_charset(&headers), None);
        // The last charset parameter wins, as in ureq.
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=iso-8859-1; charset=utf-8"),
        );
        assert_eq!(transcoding_charset(&headers), None);
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8; charset=iso-8859-1"),
        );
        assert_eq!(transcoding_charset(&headers).as_deref(), Some("iso-8859-1"));
    }

    #[test]
    fn ranged_206_chunked_whole_file_without_declaration_reads() {
        // An ordinary unencoded chunked 206 carries no
        // `Content-Encoding` field, and reads: the recording
        // transport captured the origin's coding on the wire, so
        // absence proves identity — a coded chunked response
        // would have recorded its coding and been refused. The
        // range still cannot stand in for that proof: a decoded
        // byte count does not establish that `Content-Range`
        // describes the returned representation.
        let body = b"abcdefgh";
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Transfer-Encoding", "chunked"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        assert_eq!(outcome.unwrap(), body);
    }

    #[test]
    fn ranged_206_partial_file_is_a_server_error() {
        // An in-cap 206 that is not the whole file must not return
        // as success: the caller asked for a whole file, and four
        // bytes of an eight-byte file is not one.
        let body = b"abcd";
        let response = raw_response(
            "206 Partial Content",
            &[("Content-Range", "bytes 0-3/8"), ("Content-Length", "4")],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn ranged_206_confirmed_oversize_is_content_too_large() {
        // The complete length is over the cap even though the
        // returned slice fits it: the representation is oversize,
        // and the slice is a partial file either way.
        let body = b"abcdefgh";
        let response = raw_response(
            "206 Partial Content",
            &[("Content-Range", "bytes 0-7/100"), ("Content-Length", "8")],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
    }

    #[test]
    fn ranged_206_range_over_cap_with_a_full_body_is_content_too_large() {
        // The range itself is longer than the cap and the body
        // delivers all of it: the representation is confirmed
        // oversize, so the over-cap read reports ContentTooLarge.
        let body = vec![b'a'; 100];
        let response = raw_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-99/100"),
                ("Content-Length", "100"),
            ],
            &body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
    }

    #[test]
    fn ranged_206_overlong_body_is_a_server_error() {
        // The range claims the whole file at 8 bytes and the
        // body carries 9: the body is longer than the declared
        // total, so the mismatch is a server error — not
        // ContentTooLarge, which would claim the representation
        // is over the cap. The response declares identity over
        // chunked framing, so the refusal comes from the length
        // check, not from conflicting framing: a length-delimited
        // body would deliver only its declared length.
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Encoding", "identity"),
                ("Transfer-Encoding", "chunked"),
            ],
            b"abcdefghi",
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("exceeds the 8-byte limit"),
            "refusal names the length: {err}"
        );
    }

    #[test]
    fn ranged_206_without_content_range_is_a_server_error() {
        let body = b"abcdefgh";
        let response = raw_response("206 Partial Content", &[("Content-Length", "8")], body);
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn ranged_206_duplicate_content_range_is_a_server_error() {
        // Two Content-Range fields are ambiguous: the first may
        // describe the whole file while the second describes
        // another range, so a duplicated field proves nothing.
        let body = b"abcdefgh";
        let response = raw_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Length", "8"),
            ],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn ranged_206_whole_file_range_with_a_short_body_is_a_server_error() {
        // The range header claims the whole file, but the body is
        // shorter than the total: the header alone does not prove
        // the file — the bytes must match it too. The short body
        // is delivered chunked with no declared length, so the
        // failure comes from reading the body, not a header check.
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/8"),
                ("Content-Encoding", "identity"),
                ("Transfer-Encoding", "chunked"),
            ],
            b"abcde",
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("206 body is 5 bytes"),
            "refusal names the short body: {err}"
        );
    }

    #[test]
    fn ranged_206_short_body_with_an_over_cap_total_is_a_server_error() {
        // The total is over the cap, but the body does not match
        // the range either: the body is checked first, so a short
        // body is a server error, not a confirmed oversize.
        let response = raw_chunked_response(
            "206 Partial Content",
            &[
                ("Content-Range", "bytes 0-7/100"),
                ("Content-Encoding", "identity"),
                ("Transfer-Encoding", "chunked"),
            ],
            b"abcde",
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("206 body is 5 bytes"),
            "refusal names the short body: {err}"
        );
    }

    #[test]
    fn ranged_206_incoherent_range_does_not_trust_the_total() {
        // `bytes 0-99/50` contradicts itself (last past total),
        // so the total cannot confirm an oversize representation:
        // this is a malformed range, not a ContentTooLarge.
        let body = b"abcdefgh";
        let response = raw_response(
            "206 Partial Content",
            &[("Content-Range", "bytes 0-99/50"), ("Content-Length", "8")],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn ranged_204_is_not_a_successful_file_read() {
        // Only 200 takes the bounded fallback: a 204 has no body,
        // so counting it as success would present an empty file.
        let response = raw_response("204 No Content", &[("Content-Length", "0")], b"");
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn ranged_202_is_not_a_successful_file_read() {
        // A 202 accepted the request but did not serve a file:
        // like a 204, it cannot count as a successful file read.
        let body = b"queued";
        let response = raw_response("202 Accepted", &[("Content-Length", "6")], body);
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn ranged_416_confirmed_empty_reads_empty() {
        let response = raw_response(
            "416 Range Not Satisfiable",
            &[("Content-Range", "bytes */0"), ("Content-Length", "0")],
            b"",
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        assert_eq!(outcome.unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn ranged_416_for_a_nonempty_file_stays_an_error() {
        // `bytes */50` is not a confirmed-empty file: the range is
        // unsatisfiable for another reason, and the caller must hear
        // about it instead of reading an empty file.
        let response = raw_response(
            "416 Range Not Satisfiable",
            &[("Content-Range", "bytes */50"), ("Content-Length", "0")],
            b"",
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn ranged_416_plus_total_does_not_confirm_empty() {
        // `bytes */+0` is not a confirmed-empty file: the `+` is
        // outside the range grammar, so the total is malformed and
        // the 416 stays an error instead of reading an empty file.
        let response = raw_response(
            "416 Range Not Satisfiable",
            &[("Content-Range", "bytes */+0"), ("Content-Length", "0")],
            b"",
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn ranged_416_duplicate_content_range_does_not_confirm_empty() {
        // Two Content-Range fields are ambiguous: the first may
        // describe an empty file while the second describes
        // another range, so a duplicated field confirms nothing
        // and the 416 stays an error.
        let response = raw_response(
            "416 Range Not Satisfiable",
            &[
                ("Content-Range", "bytes */0"),
                ("Content-Range", "bytes */0"),
                ("Content-Length", "0"),
            ],
            b"",
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn ranged_read_requests_identity_encoding() {
        // The offsets and the cap refer to the file bytes, so the
        // ranged request must not accept a compressed response.
        let body = b"hello";
        let response = raw_response("200 OK", &[("Content-Length", "5")], body);
        let (outcome, request) = ranged_read_raw(response, 5);
        assert_eq!(outcome.unwrap(), body);
        let request = request.expect("server recorded the request");
        assert!(
            request
                .lines()
                .any(|l| l.eq_ignore_ascii_case("accept-encoding: identity")),
            "ranged request must ask for identity encoding; request: {request}"
        );
    }

    #[test]
    fn ranged_read_forces_identity_encoding_over_a_caller_choice() {
        // A caller that asks for gzip on a ranged read still gets
        // identity: the range check only holds on the identity
        // representation, so the caller's encoding choice does not
        // stand here.
        let server = LoopbackServer::serve("hello");
        let client = UreqClient::new(Timeout::default()).unwrap();
        let bytes = client
            .get_bytes_with_headers(
                &server.url(),
                &Credentials::None,
                &[("Range", "bytes=0-4"), ("Accept-Encoding", "gzip")],
                5,
            )
            .unwrap();
        assert_eq!(bytes, b"hello");
        let request = server.request().expect("server recorded the request");
        assert!(
            request
                .lines()
                .any(|l| l.eq_ignore_ascii_case("accept-encoding: identity")),
            "ranged request must force identity encoding; request: {request}"
        );
        assert!(
            !request
                .to_ascii_lowercase()
                .contains("accept-encoding: gzip"),
            "caller gzip choice must not survive; request: {request}"
        );
    }

    #[test]
    fn ranged_read_requests_identity_encoding_without_a_range() {
        // The 200 fallback requires identity on the response for
        // either request shape, so the capped read forces identity
        // even when the request carries no Range: a caller that
        // asks for gzip on an unranged capped read still gets
        // identity.
        let server = LoopbackServer::serve("hello");
        let client = UreqClient::new(Timeout::default()).unwrap();
        let bytes = client
            .get_bytes_with_headers(
                &server.url(),
                &Credentials::None,
                &[("Accept-Encoding", "gzip")],
                5,
            )
            .unwrap();
        assert_eq!(bytes, b"hello");
        let request = server.request().expect("server recorded the request");
        assert!(
            request
                .lines()
                .any(|l| l.eq_ignore_ascii_case("accept-encoding: identity")),
            "unranged capped read must ask for identity encoding; request: {request}"
        );
        assert!(
            !request
                .to_ascii_lowercase()
                .contains("accept-encoding: gzip"),
            "caller gzip choice must not survive; request: {request}"
        );
    }

    #[test]
    fn ranged_error_body_is_bounded_for_diagnostics() {
        // A non-2xx response on the capped path must not buffer the
        // shared 100 MiB error-body limit: the diagnosis read is
        // bounded, and a summary past the bound is simply absent —
        // the code-only mapping still applies. The body is valid
        // XML with the summary past the bound, so it is the bound
        // — not a parse failure — that suppresses the summary:
        // the same document read uncapped would carry it (see
        // `ranged_error_body_keeps_an_in_bound_summary`).
        let mut body = b"<status code=\"not_found\">".to_vec();
        body.extend_from_slice(&vec![b'x'; ERROR_BODY_DIAGNOSTIC_CAP + 1]);
        body.extend_from_slice(b"<summary>package gone</summary></status>");
        let response = raw_response(
            "404 Not Found",
            &[("Content-Length", &body.len().to_string())],
            &body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(
            !err.to_string().contains("package gone"),
            "a summary past the diagnostic bound must not appear: {err}"
        );
    }

    #[test]
    fn ranged_error_body_keeps_an_in_bound_summary() {
        // The bound is a bound, not a removal: a short error body
        // still carries its diagnosis.
        let body = b"<status code=\"not_found\"><summary>package gone</summary></status>";
        let response = raw_response(
            "404 Not Found",
            &[("Content-Length", &body.len().to_string())],
            body,
        );
        let (outcome, _) = ranged_read_raw(response, 8);
        let err = outcome.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(
            err.to_string().contains("package gone"),
            "an in-bound summary must appear: {err}"
        );
    }

    #[test]
    fn body_read_timeout_retries_only_for_downloads() {
        // A timed-out body read retries only for a download —
        // on an in-memory read it returns at once, so a stalled
        // server cannot multiply the documented total into a
        // multi-minute stall. A severed transfer retries either way.
        assert!(!is_retryable_body_error(
            &GeectlError::new(ErrorKind::Timeout, "stalled"),
            false
        ));
        assert!(is_retryable_body_error(
            &GeectlError::new(ErrorKind::Timeout, "stalled"),
            true
        ));
        assert!(is_retryable_body_error(
            &GeectlError::new(ErrorKind::NetworkError, "severed"),
            false
        ));
        assert!(is_retryable_body_error(
            &GeectlError::new(ErrorKind::NetworkError, "severed"),
            true
        ));
        assert!(!is_retryable_body_error(
            &GeectlError::new(ErrorKind::ServerError, "over cap"),
            true
        ));
        assert!(!is_retryable_body_error(
            &GeectlError::new(ErrorKind::InternalError, "disk"),
            true
        ));
        assert!(!is_retryable_body_error(
            &GeectlError::new(ErrorKind::AlreadyExists, "exists"),
            true
        ));
    }

    #[test]
    fn read_timeout_is_recognized_through_the_ureq_wrapper() {
        // A bare TimedOut is a timeout.
        assert!(is_read_timeout(&std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "timed out"
        )));
        // ureq's body reader converts its Error::Timeout into an
        // io error of kind Other carrying the timeout — the kind
        // alone does not say timeout, the wrapped error does.
        assert!(is_read_timeout(&std::io::Error::other(
            ureq::Error::Timeout(ureq::Timeout::PerRead)
        )));
        // A severed connection is not a timeout, wrapped or not.
        assert!(!is_read_timeout(&std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "reset"
        )));
        assert!(!is_read_timeout(&std::io::Error::other(
            ureq::Error::StatusCode(500)
        )));
    }

    #[test]
    fn body_over_cap_with_split_utf8_is_server_error() {
        // A multi-byte character split by the cap must not be reported
        // as a network error: the body is over the cap, so it is a
        // server error. (Reading into a String first produced an
        // invalid-UTF-8 I/O error mapped to NetworkError.)
        let mut data = vec![b'a'; MAX_BODY_BYTES];
        data.push(0xC3); // first byte of a 2-byte UTF-8 sequence
        let err = read_body_bytes_capped(std::io::Cursor::new(data)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn in_cap_invalid_utf8_is_server_error() {
        // A body within the cap that is not valid UTF-8 is a server
        // error, not a transport failure.
        let (debug, _) = Debug::captured(false, false);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        let data = vec![0xFF; 4];
        let err = client
            .read_response_body(std::io::Cursor::new(data), "GET", "https://example.com/x")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn get_transcoded_returns_real_chars_for_non_utf8_body() {
        // A build log carrying non-UTF-8 bytes reads instead of failing: the
        // bad bytes transcode to the characters they are.
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
            .to_vec();
        response.extend_from_slice(b"Tom\xe1s Chv\xe1tal\n");
        let server = LoopbackServer::serve_raw(response);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let body = client
            .get_transcoded(&server.url(), &Credentials::None)
            .unwrap();
        assert_eq!(body, "Tom\u{e1}s Chv\u{e1}tal\n");
        let request = server.request().expect("a request arrived");
        // The transcoded read asks for XML like the strict read: the log
        // endpoint answers the same either way.
        let headers = match request.split_once("\r\n\r\n") {
            Some((headers, _)) => headers,
            None => &request,
        };
        let accept = headers
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("accept:"))
            .map(|l| l["accept:".len()..].trim().to_string());
        assert_eq!(accept.as_deref(), Some("application/xml"));
    }

    #[test]
    fn get_transcoded_passes_valid_utf8_through_unchanged() {
        // Well-formed input is a no-op: the transcoding never rewrites bytes
        // that are already valid UTF-8.
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
            .to_vec();
        response.extend_from_slice("Tomáš Chvátal\n".as_bytes());
        let server = LoopbackServer::serve_raw(response);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let body = client
            .get_transcoded(&server.url(), &Credentials::None)
            .unwrap();
        assert_eq!(body, "Tomáš Chvátal\n");
    }

    #[test]
    fn get_transcoded_decodes_windows_1252_punctuation() {
        // Bytes in the 0x80-0x9F range are Windows-1252 punctuation, not
        // Latin-1 controls: a curly quote stays a curly quote.
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
            .to_vec();
        response.extend_from_slice(b"\x93quote\x94");
        let server = LoopbackServer::serve_raw(response);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let body = client
            .get_transcoded(&server.url(), &Credentials::None)
            .unwrap();
        assert_eq!(body, "\u{201c}quote\u{201d}");
    }

    #[test]
    fn valid_multibyte_body_is_accepted() {
        let data = "h\u{e9}llo w\u{f6}rld".repeat(10);
        let (debug, _) = Debug::captured(false, false);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        let body = client
            .read_response_body(
                std::io::Cursor::new(data.clone().into_bytes()),
                "GET",
                "https://example.com/x",
            )
            .unwrap();
        assert_eq!(body, data);
    }

    #[test]
    fn status_codes_map_to_the_right_action() {
        // Not-found and auth failures return immediately.
        assert!(
            matches!(status_action(404, "u", None), StatusAction::Return(e) if e.kind() == ErrorKind::NotFound)
        );
        assert!(
            matches!(status_action(401, "u", None), StatusAction::Return(e) if e.kind() == ErrorKind::AuthFailed)
        );
        assert!(
            matches!(status_action(403, "u", None), StatusAction::Return(e) if e.kind() == ErrorKind::AuthFailed)
        );
        // 407 is an auth failure; 410 is gone (not-found); 408 retries.
        assert!(
            matches!(status_action(407, "u", None), StatusAction::Return(e) if e.kind() == ErrorKind::AuthFailed)
        );
        assert!(
            matches!(status_action(410, "u", None), StatusAction::Return(e) if e.kind() == ErrorKind::NotFound)
        );
        assert!(
            matches!(status_action(408, "u", None), StatusAction::Retry(e) if e.kind() == ErrorKind::Timeout)
        );
        // Other 4xx are the caller's fault: InvalidInput, no retry.
        assert!(
            matches!(status_action(400, "u", None), StatusAction::Return(e) if e.kind() == ErrorKind::InvalidInput)
        );
        assert!(
            matches!(status_action(405, "u", None), StatusAction::Return(e) if e.kind() == ErrorKind::InvalidInput)
        );
        assert!(
            matches!(status_action(422, "u", None), StatusAction::Return(e) if e.kind() == ErrorKind::InvalidInput)
        );
        // 409 is a conflict with existing state, not a caller
        // fault: AlreadyExists, so a caller can match it
        // specifically instead of treating every InvalidInput as
        // a conflict.
        assert!(
            matches!(status_action(409, "u", None), StatusAction::Return(e) if e.kind() == ErrorKind::AlreadyExists)
        );
        // 429 maps as a rate limit (the executor gates its
        // retry on `Retry-After`), 5xx as a server fault.
        assert!(
            matches!(status_action(429, "u", None), StatusAction::Retry(e) if e.kind() == ErrorKind::RateLimited)
        );
        assert!(
            matches!(status_action(500, "u", None), StatusAction::Retry(e) if e.kind() == ErrorKind::ServerError)
        );
        assert!(
            matches!(status_action(503, "u", None), StatusAction::Retry(e) if e.kind() == ErrorKind::ServerError)
        );
    }

    #[test]
    fn result_limit_403_is_not_an_auth_failure() {
        // The OBS search result-limit body on a 403 is a
        // result-limit refusal, not an auth failure: the
        // credentials are fine, the search is too broad.
        let limit_body = "<status code=\"search_results_exceed_configured_limit\">\n  <summary>The number of results returned by the performed search exceeds the configured limit.</summary>\n</status>";
        assert!(matches!(
            status_action_with_body(403, "u", limit_body),
            StatusAction::Return(e) if e.kind() == ErrorKind::ResultLimitExceeded
        ));
        assert_eq!(
            ErrorKind::ResultLimitExceeded.code(),
            "result_limit_exceeded"
        );
        assert_eq!(ErrorKind::ResultLimitExceeded.exit_code(), 23);
        // A 403 without the marker is still an auth failure.
        assert!(matches!(
            status_action_with_body(403, "u", ""),
            StatusAction::Return(e) if e.kind() == ErrorKind::AuthFailed
        ));
        assert!(matches!(
            status_action_with_body(403, "u", "<status code=\"forbidden\"><summary>no</summary></status>"),
            StatusAction::Return(e) if e.kind() == ErrorKind::AuthFailed
        ));
        // The marker only matters on 403: other statuses map as
        // status_action maps them, body or not.
        assert!(matches!(
            status_action_with_body(404, "u", limit_body),
            StatusAction::Return(e) if e.kind() == ErrorKind::NotFound
        ));
        assert!(matches!(
            status_action_with_body(500, "u", limit_body),
            StatusAction::Retry(e) if e.kind() == ErrorKind::ServerError
        ));
    }

    #[test]
    fn non_2xx_error_names_the_status_summary() {
        // A 404 whose body names the cause reads with the cause, not just the code.
        let body = "<status code=\"404\"><summary>repository 'openSUSE:Factory/standard' has no architecture 'aarch64'</summary><details>not found</details></status>";
        match status_action_with_body(404, "u", body) {
            StatusAction::Return(err) => {
                assert_eq!(err.kind(), ErrorKind::NotFound);
                assert_eq!(
                    err.context,
                    "u returned 404: repository 'openSUSE:Factory/standard' has no architecture 'aarch64'"
                );
            }
            StatusAction::Retry(_) => panic!("a 404 must return, not retry"),
        }
    }

    #[test]
    fn non_2xx_error_without_a_summary_keeps_the_code_only_message() {
        // A body that is not an OBS <status> document, and an empty summary,
        // leave the message exactly as before.
        match status_action_with_body(404, "u", "plain text, no status element") {
            StatusAction::Return(err) => {
                assert_eq!(err.kind(), ErrorKind::NotFound);
                assert_eq!(err.context, "u returned 404");
            }
            StatusAction::Retry(_) => panic!("a 404 must return, not retry"),
        }
        match status_action_with_body(
            404,
            "u",
            "<status code=\"404\"><summary>  </summary></status>",
        ) {
            StatusAction::Return(err) => assert_eq!(err.context, "u returned 404"),
            StatusAction::Retry(_) => panic!("a 404 must return, not retry"),
        }
    }

    #[test]
    fn result_limit_403_keeps_the_code_only_message() {
        // The search-limit marker still wins over the summary: the limit
        // refusal names the limit, not the body's summary.
        match status_action_with_body(403, "u", SEARCH_RESULT_LIMIT_BODY) {
            StatusAction::Return(err) => {
                assert_eq!(err.kind(), ErrorKind::ResultLimitExceeded);
                assert_eq!(err.context, "u returned 403");
            }
            StatusAction::Retry(_) => panic!("a 403 must return, not retry"),
        }
    }

    #[test]
    fn status_summary_unescapes_entities() {
        // The summary is XML text: entities unescape like any other server text.
        assert_eq!(
            status_summary("<status code=\"400\"><summary>a &amp; b &lt;c&gt;</summary></status>")
                .as_deref(),
            Some("a & b <c>")
        );
    }

    #[test]
    fn status_summary_strips_controls_and_collapses_to_one_line() {
        let body = "<status code=\"400\"><summary>bad \u{1b}[2J input&#27;[1m line\nnext</summary></status>";
        assert_eq!(status_summary(body).as_deref(), Some("bad input line next"));
    }

    #[test]
    fn status_summary_redacts_credential_shapes() {
        // The server's diagnosis is echoed into the error and the
        // debug retry line: a credential it names must not ride
        // along, in assignment, scheme, URL, or prefix shape.
        for body in [
            "<status code=\"401\"><summary>token=tok-fake refused</summary></status>",
            "<status code=\"401\"><summary>Bearer abcdef0123456789fake refused</summary></status>",
            r#"{"message": "see https://alice:pw-fake@host.example/x"}"#,
            r#"{"message": "key ghp_0123456789abcdefghijFAKE refused"}"#,
        ] {
            let summary = status_summary(body).expect("a summary is present");
            for secret in [
                "tok-fake",
                "abcdef0123456789fake",
                "pw-fake",
                "ghp_0123456789abcdefghijFAKE",
            ] {
                assert!(!summary.contains(secret), "{body} -> {summary}");
            }
        }
        // An ordinary diagnosis passes through unchanged,
        // status prose naming a code beside a long word
        // included.
        assert_eq!(
            status_summary("<status code=\"400\"><summary>bad input</summary></status>").as_deref(),
            Some("bad input")
        );
        assert_eq!(
            status_summary(
                "<status code=\"500\"><summary>status code 500 for repository foo</summary></status>"
            )
            .as_deref(),
            Some("status code 500 for repository foo")
        );
    }

    #[test]
    fn status_summary_caps_an_oversized_summary() {
        let long = "x".repeat(10_000);
        let body = format!("<status code=\"500\"><summary>{long}</summary></status>");
        let summary = status_summary(&body).expect("a summary is present");
        assert_eq!(summary.chars().count(), STATUS_SUMMARY_MAX_CHARS);
        assert!(summary.chars().all(|c| c == 'x'));
    }

    #[test]
    fn status_summary_reads_a_gitea_json_message() {
        // A Gitea JSON error body carries the diagnosis in `message`, not in an
        // OBS <status> document.
        assert_eq!(
            status_summary(r#"{"message": "Validation failed", "documentation_url": "https://example.invalid"}"#)
                .as_deref(),
            Some("Validation failed")
        );
        // No string `message` is no diagnosis: empty, non-string, non-object, not JSON.
        assert_eq!(status_summary(r#"{"message": ""}"#), None);
        assert_eq!(status_summary(r#"{"message": 422}"#), None);
        assert_eq!(status_summary("[1, 2]"), None);
        assert_eq!(status_summary("not json"), None);
    }

    #[test]
    fn non_2xx_error_names_the_gitea_json_message() {
        // A Gitea 422 whose body names the cause reads with the cause, not just the code.
        match status_action_with_body(422, "u", r#"{"message": "Validation failed"}"#) {
            StatusAction::Return(err) => {
                assert_eq!(err.kind(), ErrorKind::InvalidInput);
                assert_eq!(err.context, "u returned 422: Validation failed");
            }
            StatusAction::Retry(_) => panic!("a 422 must return, not retry"),
        }
    }

    #[test]
    fn status_403_carries_the_permission_remediation() {
        // A 403 is a permission denial, not bad credentials: the remediation
        // names the permission ask.
        match status_action(403, "u", None) {
            StatusAction::Return(err) => {
                assert_eq!(err.kind(), ErrorKind::AuthFailed);
                assert_eq!(err.status(), Some(403));
                let remediation = err.remediation();
                assert!(remediation.contains("permission"), "got {remediation}");
                assert!(!remediation.contains("credentials"), "got {remediation}");
            }
            StatusAction::Retry(_) => panic!("a 403 must return, not retry"),
        }
        // A 401 keeps the kind's credentials remediation.
        match status_action(401, "u", None) {
            StatusAction::Return(err) => {
                assert_eq!(err.kind(), ErrorKind::AuthFailed);
                assert_eq!(err.remediation(), ErrorKind::AuthFailed.remediation());
            }
            StatusAction::Retry(_) => panic!("a 401 must return, not retry"),
        }
    }

    #[test]
    fn status_403_with_a_json_summary_names_the_cause_and_the_permission() {
        // The summary rides in the context; the remediation stays the permission ask.
        match status_action_with_body(403, "u", r#"{"message": "Forbidden"}"#) {
            StatusAction::Return(err) => {
                assert_eq!(err.kind(), ErrorKind::AuthFailed);
                assert_eq!(err.context, "u returned 403: Forbidden");
                assert!(err.remediation().contains("permission"));
            }
            StatusAction::Retry(_) => panic!("a 403 must return, not retry"),
        }
    }

    #[test]
    fn status_summary_rejects_a_statusfoo_element() {
        assert_eq!(
            status_summary("<statusfoo code=\"404\"><summary>nope</summary></statusfoo>"),
            None
        );
    }

    #[test]
    fn status_summary_rejects_a_summary_outside_the_status_element() {
        assert_eq!(
            status_summary("<status code=\"404\"></status><summary>outside</summary>"),
            None
        );
    }

    #[test]
    fn status_summary_rejects_mismatched_and_missing_closes() {
        assert_eq!(
            status_summary("<status code=\"404\"><summary>no close</status>"),
            None
        );
        assert_eq!(
            status_summary("<status code=\"404\"><summary>unclosed"),
            None
        );
    }

    #[test]
    fn status_summary_ignores_a_summary_in_a_comment_or_cdata() {
        assert_eq!(
            status_summary("<status code=\"404\"><!-- <summary>hidden</summary> --></status>"),
            None
        );
        assert_eq!(
            status_summary("<status code=\"404\"><![CDATA[<summary>hidden</summary>]]></status>"),
            None
        );
        assert_eq!(
            status_summary("<status code=\"404\"><summary><![CDATA[text]]></summary></status>"),
            None
        );
    }

    #[test]
    fn status_summary_requires_a_status_code() {
        assert_eq!(
            status_summary("<status><summary>no code</summary></status>"),
            None
        );
    }

    #[test]
    fn get_404_with_status_summary_names_the_cause() {
        let server = LoopbackServer::serve_status(
            "<status code=\"404\"><summary>repository 'openSUSE:Factory/standard' has no architecture 'aarch64'</summary></status>",
            404,
        );
        let client = UreqClient::new(Timeout::default()).unwrap();
        let err = client.get(&server.url()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(
            err.context.contains("has no architecture 'aarch64'"),
            "context: {}",
            err.context
        );
    }

    // --- Authenticated-request tests (loopback server, fixture creds) ---

    /// An [`AuthProvider`] returning fixed credentials, for tests. The
    /// real providers read the process environment; this one lets the
    /// HTTP tests supply exact credentials without touching env vars.
    struct FixedAuth(Credentials);

    impl AuthProvider for FixedAuth {
        fn credentials(&self) -> Result<Credentials, GeectlError> {
            Ok(self.0.clone())
        }
    }

    /// The offset of the first occurrence of `needle` in `haystack`,
    /// if any. A byte search, not a text search: the header/body
    /// boundary must be found in the raw request bytes (see
    /// `serve_once`), not in a lossy decoding of them.
    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    /// The outcome of reading one request from a loopback
    /// connection: the bytes read, and whether the read ran to
    /// completion (the header/body boundary plus any declared
    /// body) or stopped early on timeout, EOF or a read error.
    /// Only the retry fixture (`serve_attempt_responses`, via
    /// `is_complete_get`) requires `Complete`: a partial read
    /// is not a request to probe or answer there.
    enum RequestRead {
        /// Headers plus any declared body, all read.
        Complete(Vec<u8>),
        /// Bytes read before the read stopped early.
        Partial(Vec<u8>),
    }

    impl RequestRead {
        /// The bytes read, whether the read completed or stopped
        /// early. Fixtures that record the request verbatim use
        /// this: the recorded value is asserted, so a partial
        /// read fails the test instead of passing it.
        fn into_bytes(self) -> Vec<u8> {
            match self {
                RequestRead::Complete(buf) | RequestRead::Partial(buf) => buf,
            }
        }

        /// Whether the read completed and the request is a GET:
        /// the probe gate for `serve_attempt_responses`. A
        /// partial read never satisfies this. The `Complete`
        /// arm checks just the method: `read_request` only
        /// constructs `Complete` after finding the header
        /// terminator, so re-checking it here would check the
        /// boundary twice.
        fn is_complete_get(&self) -> bool {
            match self {
                RequestRead::Complete(buf) => buf.starts_with(b"GET "),
                RequestRead::Partial(_) => false,
            }
        }
    }

    /// Read one request (headers + body) from a loopback connection:
    /// the body length comes from Content-Length (a request without
    /// one has no body). Reading headers only would leave a POST body
    /// unread and the recorded request incomplete. Shared by the
    /// one-shot and counting servers. The outcome says whether the
    /// read completed or stopped early on timeout, EOF or a read
    /// error — only the retry fixture must check it, via
    /// `is_complete_get`; the other fixtures answer on whatever
    /// bytes arrived.
    fn read_request(stream: &mut std::net::TcpStream) -> RequestRead {
        use std::io::Read;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break RequestRead::Partial(buf),
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    // Search the raw bytes for the header/body
                    // boundary: decoding first would let a multi-byte
                    // body sequence mimic (or hide) the boundary in
                    // the lossy text. Only the header slice is
                    // decoded, for the Content-Length parse.
                    if let Some(end) = find_subslice(&buf, b"\r\n\r\n") {
                        let header_end = end + 4;
                        let header_text = String::from_utf8_lossy(&buf[..end]);
                        let content_length: usize = header_text
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    v.trim().parse().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if buf.len() >= header_end + content_length {
                            break RequestRead::Complete(buf);
                        }
                    }
                }
                Err(_) => break RequestRead::Partial(buf),
            }
        }
    }

    /// A one-shot loopback HTTP server for auth tests: accepts a single
    /// request, records it (method line, headers, body), and answers
    /// with the given body. The client talks to it over plain http:// —
    /// loopback only, fixture credentials only, never a real endpoint
    /// and never a real credential. The accept/read are bounded (5s)
    /// so a test that never connects fails instead of hanging the suite.
    pub(crate) struct LoopbackServer {
        port: u16,
        handle: std::thread::JoinHandle<Option<String>>,
    }

    impl LoopbackServer {
        /// Accept one request, record it (method line, headers, body),
        /// answer with `response`, and return the port plus the handle
        /// that yields the recorded request. The read is
        /// Content-Length-aware: reading headers only would leave a
        /// POST body unread and the recorded request incomplete.
        fn serve_once(response: Vec<u8>) -> (u16, std::thread::JoinHandle<Option<String>>) {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
            listener.set_nonblocking(true).expect("nonblocking");
            let port = listener.local_addr().expect("local addr").port();
            let handle = crate::env::spawn_thread(move || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break Some(stream),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if std::time::Instant::now() > deadline {
                                break None;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        Err(_) => break None,
                    }
                }?;
                use std::io::Write;
                // On macOS/BSD, the accepted stream inherits the
                // listener's non-blocking mode: without this
                // the read below returns WouldBlock at once
                // (and the read timeout is a no-op), so the
                // server answers a request it never read.
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let buf = read_request(&mut stream).into_bytes();
                let request = String::from_utf8_lossy(&buf).into_owned();
                let _ = stream.write_all(&response);
                Some(request)
            });
            (port, handle)
        }

        /// Answer one request with raw `response` bytes: for
        /// bodies that are not valid UTF-8, which cannot be a `String`.
        pub(crate) fn serve_raw(response: Vec<u8>) -> Self {
            let (port, handle) = Self::serve_once(response);
            LoopbackServer { port, handle }
        }

        pub(crate) fn serve(body: &'static str) -> Self {
            Self::serve_status(body, 200)
        }

        fn serve_status(body: &'static str, status: u16) -> Self {
            let reason = if status == 200 { "OK" } else { "Error" };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let (port, handle) = Self::serve_once(response.into_bytes());
            LoopbackServer { port, handle }
        }

        /// Answer 302 to `location`: the client must follow it, and
        /// must not carry the Authorization header to the target.
        pub(crate) fn serve_redirect(location: &str) -> Self {
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let (port, handle) = Self::serve_once(response.into_bytes());
            LoopbackServer { port, handle }
        }

        pub(crate) fn url(&self) -> String {
            format!("http://127.0.0.1:{}/test", self.port)
        }

        /// The recorded request (method line, headers, body), if the
        /// client connected.
        pub(crate) fn request(self) -> Option<String> {
            self.handle.join().ok().flatten()
        }

        fn authorization(self) -> Option<String> {
            self.request().and_then(|request| {
                // Headers only: a body line that happens to start
                // with "authorization:" is not a header.
                let headers = match request.split_once("\r\n\r\n") {
                    Some((headers, _)) => headers,
                    None => &request,
                };
                headers
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                    .map(|l| l["authorization:".len()..].trim().to_string())
            })
        }
    }

    /// A loopback server that counts requests instead of serving once:
    /// for the retry tests, which must prove the client made exactly
    /// one attempt against a 429 or a 500. The accept loop runs until
    /// the server is dropped; dropping connects once to unblock the
    /// accept, then joins the thread.
    struct CountingServer {
        port: u16,
        hits: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl CountingServer {
        fn serve_status(body: &'static str, status: u16) -> Self {
            let reason = if status == 200 { "OK" } else { "Error" };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("bind counting server");
            listener.set_nonblocking(true).expect("nonblocking");
            let port = listener.local_addr().expect("local addr").port();
            let hits = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            let hits_thread = Arc::clone(&hits);
            let stop_thread = Arc::clone(&stop);
            let handle = crate::env::spawn_thread(move || {
                loop {
                    if stop_thread.load(Ordering::Relaxed) {
                        break;
                    }
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            use std::io::Write;
                            // On macOS/BSD, the accepted stream inherits the
                            // listener's non-blocking mode: without this
                            // the read below returns WouldBlock at once
                            // (and the read timeout is a no-op), so the
                            // server answers a request it never read.
                            let _ = stream.set_nonblocking(false);
                            let _ =
                                stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                            // The content is discarded; only the count
                            // matters. Reading it fully keeps the client
                            // from blocking on a half-read write.
                            let _ = read_request(&mut stream);
                            hits_thread.fetch_add(1, Ordering::Relaxed);
                            let _ = stream.write_all(response.as_bytes());
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            });
            CountingServer {
                port,
                hits,
                stop,
                handle: Some(handle),
            }
        }

        fn url(&self) -> String {
            format!("http://127.0.0.1:{}/test", self.port)
        }

        fn hits(&self) -> usize {
            self.hits.load(Ordering::Relaxed)
        }
    }

    impl Drop for CountingServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            // Unblock the accept loop, then join.
            let _ = std::net::TcpStream::connect(format!("127.0.0.1:{}", self.port));
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    /// A sequential loopback server for the session-cookie
    /// tests: answers each connection with the next response
    /// in order and records every request, so a test can prove
    /// which authentication each attempt carried. The accept
    /// loop is deadline-bounded: a client that makes fewer
    /// requests than scripted fails the assertions instead of
    /// hanging the suite.
    struct SessionServer {
        port: u16,
        handle: std::thread::JoinHandle<Vec<String>>,
    }

    impl SessionServer {
        fn serve(responses: Vec<String>) -> SessionServer {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
            listener.set_nonblocking(true).expect("nonblocking");
            let port = listener.local_addr().expect("local addr").port();
            let handle = crate::env::spawn_thread(move || {
                use std::io::Write;
                let mut requests = Vec::new();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
                for response in &responses {
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break Some(stream),
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                if std::time::Instant::now() > deadline {
                                    break None;
                                }
                                std::thread::sleep(std::time::Duration::from_millis(10));
                            }
                            Err(_) => break None,
                        }
                    };
                    let Some(stream) = stream.as_mut() else {
                        break;
                    };
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let buf = read_request(stream).into_bytes();
                    requests.push(String::from_utf8_lossy(&buf).into_owned());
                    let _ = stream.write_all(response.as_bytes());
                }
                requests
            });
            SessionServer { port, handle }
        }

        fn url(&self) -> String {
            format!("http://127.0.0.1:{}/test", self.port)
        }

        fn requests(self) -> Vec<String> {
            self.handle.join().expect("session server thread")
        }
    }

    /// One scripted response: `status`, an optional
    /// `Set-Cookie` value, and a short body.
    fn session_response(status: u16, set_cookie: Option<&str>) -> String {
        let reason = if status == 200 { "OK" } else { "Error" };
        let cookie = match set_cookie {
            Some(value) => format!("Set-Cookie: {value}\r\n"),
            None => String::new(),
        };
        format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n{cookie}Connection: close\r\n\r\nok"
        )
    }

    fn request_header(request: &str, name: &str) -> Option<String> {
        let headers = request.split("\r\n\r\n").next().unwrap_or(request);
        headers.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_string())
        })
    }

    fn basic(username: &str) -> Credentials {
        Credentials::Basic {
            username: username.to_string(),
            password: "secret".into(),
        }
    }

    #[test]
    fn session_cookie_replaces_basic_for_the_same_login_only() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let server = SessionServer::serve(vec![
            session_response(200, Some("openSUSE_session=abc123; Path=/; HttpOnly")),
            session_response(200, None),
            session_response(200, None),
            session_response(200, None),
            session_response(200, None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        // First request: Basic auth, and the response's session
        // cookie is stored.
        client.get_with(&url, &basic("alice")).unwrap();
        // Second request, same login: the cookie instead of
        // Basic auth — no password verification on the server.
        client.get_with(&url, &basic("alice")).unwrap();
        // Another login never reuses alice's session.
        client.get_with(&url, &basic("bob")).unwrap();
        // An unauthenticated read stays unauthenticated.
        client.get_with(&url, &Credentials::None).unwrap();
        // A Bearer request never carries the session cookie.
        client
            .get_with(
                &url,
                &Credentials::Bearer {
                    token: "tok".into(),
                },
            )
            .unwrap();
        let requests = server.requests();
        assert_eq!(requests.len(), 5, "{requests:?}");
        assert!(
            request_header(&requests[0], "authorization").is_some_and(|v| v.starts_with("Basic ")),
            "first request must carry Basic auth: {}",
            redact_authorization(&requests[0])
        );
        assert_eq!(request_header(&requests[0], "cookie"), None);
        assert_eq!(
            request_header(&requests[1], "cookie").as_deref(),
            Some("openSUSE_session=abc123")
        );
        assert_eq!(request_header(&requests[1], "authorization"), None);
        assert!(
            request_header(&requests[2], "authorization").is_some_and(|v| v.starts_with("Basic ")),
            "another login must carry its own Basic auth"
        );
        assert_eq!(request_header(&requests[2], "cookie"), None);
        assert_eq!(request_header(&requests[3], "authorization"), None);
        assert_eq!(request_header(&requests[3], "cookie"), None);
        assert_eq!(request_header(&requests[4], "cookie"), None);
    }

    #[test]
    fn session_cookie_401_drops_and_retries_once_with_basic() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let server = SessionServer::serve(vec![
            session_response(200, Some("openSUSE_session=stale; Path=/; HttpOnly")),
            // The cookie is refused; the anonymous cookie on
            // the 401 must not be stored.
            session_response(401, Some("openSUSE_session=anon; Path=/; HttpOnly")),
            session_response(200, Some("openSUSE_session=fresh; Path=/; HttpOnly")),
            session_response(200, None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        client.get_with(&url, &basic("alice")).unwrap();
        // Cookie 401: dropped, retried once with Basic, and
        // the fresh cookie from that response is stored.
        client.get_with(&url, &basic("alice")).unwrap();
        client.get_with(&url, &basic("alice")).unwrap();
        let requests = server.requests();
        assert_eq!(requests.len(), 4, "{requests:?}");
        assert_eq!(
            request_header(&requests[1], "cookie").as_deref(),
            Some("openSUSE_session=stale")
        );
        assert!(
            request_header(&requests[2], "authorization").is_some_and(|v| v.starts_with("Basic ")),
            "the 401 retry must carry Basic auth"
        );
        assert_eq!(request_header(&requests[2], "cookie"), None);
        assert_eq!(
            request_header(&requests[3], "cookie").as_deref(),
            Some("openSUSE_session=fresh"),
            "the fresh cookie replaces the dropped one; the 401's cookie is never stored"
        );
        assert_eq!(request_header(&requests[3], "authorization"), None);
    }

    #[test]
    fn session_cookie_401_on_post_retries_once_but_basic_401_does_not() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let server = SessionServer::serve(vec![
            session_response(200, Some("openSUSE_session=stale; Path=/; HttpOnly")),
            session_response(401, None),
            session_response(200, None),
            session_response(401, None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        client.get_with(&url, &basic("alice")).unwrap();
        // POST with the stale cookie: refused before it ran,
        // so one Basic retry cannot duplicate it.
        client.post(&url, "<request/>", &basic("alice")).unwrap();
        // POST with Basic auth refused: no retry — the
        // credentials themselves failed.
        let err = client
            .post(&url, "<request/>", &basic("alice"))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        let requests = server.requests();
        assert_eq!(requests.len(), 4, "{requests:?}");
        assert!(requests[1].starts_with("POST "), "{}", requests[1]);
        assert_eq!(
            request_header(&requests[1], "cookie").as_deref(),
            Some("openSUSE_session=stale")
        );
        assert!(requests[2].starts_with("POST "), "{}", requests[2]);
        assert!(
            request_header(&requests[2], "authorization").is_some_and(|v| v.starts_with("Basic ")),
            "the POST retry must carry Basic auth"
        );
        assert!(requests[3].starts_with("POST "), "{}", requests[3]);
        assert!(
            request_header(&requests[3], "authorization").is_some_and(|v| v.starts_with("Basic ")),
            "a Basic 401 is not retried and carries no cookie"
        );
        assert_eq!(request_header(&requests[3], "cookie"), None);
    }

    #[test]
    fn persisted_session_cookie_survives_a_new_client_when_opted_in() {
        let state = crate::obs::test_support::TestTempDir::new("session-cookie");
        let _opt_in = RestoreVar::set("GEECTL_OBS_SESSION_COOKIE", "1");
        let _xdg = RestoreVar::set("XDG_STATE_HOME", state.0.to_str().unwrap());
        let server = SessionServer::serve(vec![
            session_response(200, Some("openSUSE_session=abc123; Path=/; HttpOnly")),
            session_response(200, None),
        ]);
        let url = server.url();
        let first = UreqClient::new(Timeout::default()).unwrap();
        first.get_with(&url, &basic("alice")).unwrap();
        drop(first);
        // The persisted store: one 0600 file under the state
        // directory, keyed by origin+login.
        let store_dir = state.0.join("geectl").join("session-cookies");
        let files: Vec<_> = std::fs::read_dir(&store_dir)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .collect();
        assert_eq!(files.len(), 1, "{files:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&files[0]).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "store file mode {mode:o}");
        }
        // A new client (a new process, for the store's
        // purposes) sends the cookie, not Basic auth.
        let second = UreqClient::new(Timeout::default()).unwrap();
        second.get_with(&url, &basic("alice")).unwrap();
        let requests = server.requests();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert_eq!(
            request_header(&requests[1], "cookie").as_deref(),
            Some("openSUSE_session=abc123")
        );
        assert_eq!(request_header(&requests[1], "authorization"), None);
    }

    #[test]
    fn corrupt_persisted_session_cookie_store_is_an_error_before_any_request() {
        let state = crate::obs::test_support::TestTempDir::new("session-cookie-corrupt");
        let _opt_in = RestoreVar::set("GEECTL_OBS_SESSION_COOKIE", "1");
        let _xdg = RestoreVar::set("XDG_STATE_HOME", state.0.to_str().unwrap());
        let server = SessionServer::serve(vec![session_response(
            200,
            Some("openSUSE_session=abc123; Path=/; HttpOnly"),
        )]);
        let url = server.url();
        let first = UreqClient::new(Timeout::default()).unwrap();
        first.get_with(&url, &basic("alice")).unwrap();
        drop(first);
        let store_dir = state.0.join("geectl").join("session-cookies");
        let store_file = std::fs::read_dir(&store_dir)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .find(|path| path.extension().is_some_and(|ext| ext == "json"))
            .expect("persisted store file");
        std::fs::write(&store_file, "not json").unwrap();
        // The corrupt store fails the call before any request
        // is sent, naming the file — never silently used and
        // never silently discarded.
        let second = UreqClient::new(Timeout::default()).unwrap();
        let err = second.get_with(&url, &basic("alice")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains(&store_file.display().to_string()),
            "{}",
            err.context
        );
        let requests = server.requests();
        assert_eq!(requests.len(), 1, "no request after the corrupt store");
    }

    #[test]
    fn session_cookie_covers_byte_and_mirror_reads() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let server = SessionServer::serve(vec![
            session_response(200, Some("openSUSE_session=abc123; Path=/; HttpOnly")),
            session_response(200, None),
            session_response(200, None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        client.get_with(&url, &basic("alice")).unwrap();
        // The byte read shares the retry executor; the mirror
        // download has its own attempt loop. Both send the
        // cookie instead of Basic auth.
        assert_eq!(
            client.get_bytes(&url, &basic("alice")).unwrap(),
            b"ok".to_vec()
        );
        let dir = crate::obs::test_support::TestTempDir::new("session-cookie-mirror");
        let path = dir.0.join("download.bin");
        let written = client
            .get_to_file_mirror(&url, &basic("alice"), &path, 1024)
            .unwrap();
        assert_eq!(written, 2);
        let requests = server.requests();
        assert_eq!(requests.len(), 3, "{requests:?}");
        for request in &requests[1..] {
            assert_eq!(
                request_header(request, "cookie").as_deref(),
                Some("openSUSE_session=abc123")
            );
            assert_eq!(request_header(request, "authorization"), None);
        }
    }

    #[test]
    fn session_cookie_is_not_stored_from_auth_refusals_or_redirects() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        // A 403, a 407, and a login redirect can all carry an
        // anonymous cookie. Storing any would suppress
        // Basic auth on every later request, with no 401 to
        // drop it: the next request must carry Basic auth.
        for status in [403, 407, 302] {
            let mut redirect = session_response(status, Some("openSUSE_session=anon; Path=/"));
            if status == 302 {
                redirect =
                    redirect.replace("Connection: close", "Location: /login\r\nConnection: close");
            }
            let server = SessionServer::serve(vec![redirect, session_response(200, None)]);
            let client = UreqClient::new(Timeout::default()).unwrap();
            let url = server.url();
            let _ = client.get_with(&url, &basic("alice"));
            client.get_with(&url, &basic("alice")).unwrap();
            let requests = server.requests();
            assert_eq!(requests.len(), 2, "status {status}: {requests:?}");
            assert!(
                request_header(&requests[1], "authorization")
                    .is_some_and(|v| v.starts_with("Basic ")),
                "status {status}: the refusal's cookie must not replace Basic auth"
            );
            assert_eq!(request_header(&requests[1], "cookie"), None);
        }
    }

    #[test]
    fn session_cookie_is_not_stored_from_unproven_responses() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        // A non-2xx answer proves no authenticated session: a
        // 400 or 404 can carry an anonymous cookie, and
        // storing it would suppress Basic auth on every later
        // request. Only a 2xx to a credentialed attempt earns
        // capture.
        for status in [400, 404] {
            let server = SessionServer::serve(vec![
                session_response(status, Some("openSUSE_session=anon; Path=/")),
                session_response(200, None),
            ]);
            let client = UreqClient::new(Timeout::default()).unwrap();
            let url = server.url();
            let _ = client.get_with(&url, &basic("alice"));
            client.get_with(&url, &basic("alice")).unwrap();
            let requests = server.requests();
            assert_eq!(requests.len(), 2, "status {status}: {requests:?}");
            assert!(
                request_header(&requests[1], "authorization")
                    .is_some_and(|v| v.starts_with("Basic ")),
                "status {status}: the unproven cookie must not replace Basic auth"
            );
            assert_eq!(request_header(&requests[1], "cookie"), None);
        }
        // A cookie-authenticated 404 does not rotate the
        // stored cookie either: the proven cookie stays.
        let server = SessionServer::serve(vec![
            session_response(200, Some("openSUSE_session=one; Path=/")),
            session_response(404, Some("openSUSE_session=two; Path=/")),
            session_response(200, None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        client.get_with(&url, &basic("alice")).unwrap();
        let _ = client.get_with(&url, &basic("alice"));
        client.get_with(&url, &basic("alice")).unwrap();
        let requests = server.requests();
        assert_eq!(requests.len(), 3, "{requests:?}");
        assert_eq!(
            request_header(&requests[2], "cookie").as_deref(),
            Some("openSUSE_session=one")
        );
    }

    #[test]
    fn unsigned_signature_success_stores_no_session_cookie() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let dir = crate::obs::test_support::TestTempDir::new("signature-anon-cookie");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        // The unsigned first attempt draws an anonymous 200
        // with a cookie: the attempt presented no credential,
        // so nothing is stored and the next attempt is still
        // unsigned, never cookie-authenticated.
        let server = SessionServer::serve(vec![
            session_response(200, Some("openSUSE_session=anon; Path=/")),
            session_response(200, None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        let err = client.get_with(&url, &credentials).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        let err = client.get_with(&url, &credentials).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        let requests = server.requests();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert_eq!(request_header(&requests[1], "cookie"), None);
        assert_eq!(request_header(&requests[1], "authorization"), None);
    }

    #[test]
    fn session_cookie_401_drops_and_unproven_retry_cookie_is_not_stored() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        // Basic 200 stores a cookie; the cookie is refused and
        // dropped, the Basic retry draws a 500 carrying a
        // cookie (unproven, never stored), and the transient
        // retry carries Basic auth again, not that cookie. Its
        // 200 stores the fresh cookie for the next call.
        let server = SessionServer::serve(vec![
            session_response(200, Some("openSUSE_session=one; Path=/")),
            session_response(401, None),
            session_response(500, Some("openSUSE_session=two; Path=/")),
            session_response(200, Some("openSUSE_session=three; Path=/")),
            session_response(200, None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        client.get_with(&url, &basic("alice")).unwrap();
        client.get_with(&url, &basic("alice")).unwrap();
        client.get_with(&url, &basic("alice")).unwrap();
        let requests = server.requests();
        assert_eq!(requests.len(), 5, "{requests:?}");
        assert_eq!(
            request_header(&requests[1], "cookie").as_deref(),
            Some("openSUSE_session=one")
        );
        assert!(
            request_header(&requests[2], "authorization").is_some_and(|v| v.starts_with("Basic ")),
            "the refused cookie is dropped for the Basic retry"
        );
        assert_eq!(request_header(&requests[2], "cookie"), None);
        assert!(
            request_header(&requests[3], "authorization").is_some_and(|v| v.starts_with("Basic ")),
            "the 500's cookie is unproven and must not replace Basic auth"
        );
        assert_eq!(request_header(&requests[3], "cookie"), None);
        assert_eq!(
            request_header(&requests[4], "cookie").as_deref(),
            Some("openSUSE_session=three")
        );
    }

    #[test]
    fn auth_breaker_blocks_repeat_requests_after_a_401() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::remove("XDG_STATE_HOME");
        let server = CountingServer::serve_status("bad credentials", 401);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        let err = client.get_with(&url, &basic("alice")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(server.hits(), 1);
        // The same credential to the same origin is refused
        // locally: no second probe reaches the server.
        let err = client.get_with(&url, &basic("alice")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        assert_eq!(server.hits(), 1, "a tripped breaker sends nothing");
        // A changed password is a different credential: it
        // probes once, and its own 401 trips its own breaker.
        let changed = Credentials::Basic {
            username: "alice".to_string(),
            password: "rotated".into(),
        };
        let _ = client.get_with(&url, &changed).unwrap_err();
        assert_eq!(server.hits(), 2, "a changed credential probes once");
        let _ = client.get_with(&url, &changed).unwrap_err();
        assert_eq!(server.hits(), 2);
        // Another login probes on its own breaker.
        let _ = client.get_with(&url, &basic("bob")).unwrap_err();
        assert_eq!(server.hits(), 3);
        // An unauthenticated read carries no credential to
        // protect and is never blocked by the breaker.
        let _ = client.get_with(&url, &Credentials::None).unwrap_err();
        assert_eq!(server.hits(), 4);
    }

    #[test]
    fn auth_breaker_persists_across_clients_without_storing_the_secret() {
        // One distinctive synthetic marker is both the
        // credential presented and the string asserted absent
        // from the persisted file, so the assertion fails if
        // the password is ever written verbatim.
        const SECRET_MARKER: &str = "auth-breaker-secret-marker-7f3b";
        let credential = Credentials::Basic {
            username: "alice".to_string(),
            password: SECRET_MARKER.into(),
        };
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker");
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::set("XDG_STATE_HOME", state.0.to_str().unwrap());
        let server = CountingServer::serve_status("bad credentials", 401);
        let url = server.url();
        let first = UreqClient::new(Timeout::default()).unwrap();
        let _ = first.get_with(&url, &credential).unwrap_err();
        drop(first);
        assert_eq!(server.hits(), 1);
        // The persisted trip: one 0600 file under the state
        // directory, and the password appears nowhere in it.
        let breaker_dir = state.0.join("geectl").join("auth-breaker");
        let files: Vec<_> = std::fs::read_dir(&breaker_dir)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .collect();
        assert_eq!(files.len(), 1, "{files:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&files[0]).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "breaker file mode {mode:o}");
            let dir_mode = std::fs::metadata(&breaker_dir)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(dir_mode & 0o777, 0o700, "breaker dir mode {dir_mode:o}");
        }
        let stored = std::fs::read_to_string(&files[0]).unwrap();
        assert!(
            !stored.contains(SECRET_MARKER),
            "the secret must not be persisted"
        );
        // A new client (a new process, for the breaker's
        // purposes) refuses the same credential locally.
        let second = UreqClient::new(Timeout::default()).unwrap();
        let err = second.get_with(&url, &credential).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        assert_eq!(server.hits(), 1, "the persisted breaker sends nothing");
    }

    #[test]
    fn auth_breaker_does_not_trip_on_403() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::remove("XDG_STATE_HOME");
        // A 403 is a permission denial with accepted
        // credentials, not a failed login: it never trips.
        let server = CountingServer::serve_status("forbidden", 403);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        let _ = client.get_with(&url, &basic("alice")).unwrap_err();
        let _ = client.get_with(&url, &basic("alice")).unwrap_err();
        assert_eq!(server.hits(), 2);
    }

    #[test]
    fn auth_breaker_shares_state_across_methods() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::remove("XDG_STATE_HOME");
        let server = CountingServer::serve_status("bad credentials", 401);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        // A POST 401 (single-attempt executor) trips the same
        // breaker a GET (retry executor) consults, and a
        // Bearer <redacted> trips its own.
        let _ = client
            .post(&url, "<request/>", &basic("alice"))
            .unwrap_err();
        assert_eq!(server.hits(), 1);
        let _ = client.get_with(&url, &basic("alice")).unwrap_err();
        assert_eq!(server.hits(), 1, "the GET is refused locally");
        let bearer = Credentials::Bearer {
            token: "token-one".into(),
        };
        let _ = client.get_with(&url, &bearer).unwrap_err();
        assert_eq!(server.hits(), 2, "the Bearer <redacted> probes once");
        let _ = client.get_with(&url, &bearer).unwrap_err();
        assert_eq!(
            server.hits(),
            2,
            "the Bearer <redacted> is then refused locally"
        );
    }

    #[test]
    fn auth_breaker_bounds_401s_after_a_proven_success_without_persisting() {
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-proven");
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::set("XDG_STATE_HOME", state.0.to_str().unwrap());
        // The credential proves itself, then answers 401: a
        // resource-specific refusal (a download-on-demand
        // binary answers 401 to valid credentials), not a
        // failed login. It must not persist a trip that blocks
        // the next process, but consecutive 401s in this
        // process are still bounded.
        let server = SessionServer::serve(vec![
            session_response(200, None),
            session_response(401, None),
            session_response(401, None),
            session_response(401, None),
            session_response(200, None),
        ]);
        let url = server.url();
        let client = UreqClient::new(Timeout::default()).unwrap();
        client.get_with(&url, &basic("alice")).unwrap();
        for _ in 0..3 {
            let err = client.get_with(&url, &basic("alice")).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::AuthFailed);
        }
        let err = client.get_with(&url, &basic("alice")).unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        drop(client);
        // No persisted trip: a new client probes again.
        let second = UreqClient::new(Timeout::default()).unwrap();
        second.get_with(&url, &basic("alice")).unwrap();
        let requests = server.requests();
        assert_eq!(requests.len(), 5, "{requests:?}");
    }

    #[test]
    fn auth_breaker_recovery_request_runs_past_the_bound_and_stops_when_rejected() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::remove("XDG_STATE_HOME");
        // Proven success, then resource-specific 401s exhaust
        // the in-process bound: an ordinary request is refused
        // locally, the designated recovery request runs and
        // its success resets the bound. Exhausted again, the
        // recovery request runs once and its 401 stops both
        // ordinary and further recovery requests.
        let server = SessionServer::serve(vec![
            session_response(200, None),
            session_response(401, None),
            session_response(401, None),
            session_response(401, None),
            session_response(200, None),
            session_response(401, None),
            session_response(401, None),
            session_response(401, None),
            session_response(401, None),
        ]);
        let url = server.url();
        let client = UreqClient::new(Timeout::default()).unwrap();
        client.get_with(&url, &basic("alice")).unwrap();
        for _ in 0..3 {
            let _ = client.get_with(&url, &basic("alice")).unwrap_err();
        }
        let err = client.get_with(&url, &basic("alice")).unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        client.get_with_recovery(&url, &basic("alice")).unwrap();
        for _ in 0..3 {
            let _ = client.get_with(&url, &basic("alice")).unwrap_err();
        }
        let err = client.get_with_recovery(&url, &basic("alice")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        let err = client.get_with_recovery(&url, &basic("alice")).unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        let err = client.get_with(&url, &basic("alice")).unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        let requests = server.requests();
        assert_eq!(requests.len(), 9, "{requests:?}");
    }

    #[test]
    fn auth_breaker_recovery_downloads_run_past_the_bound() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::remove("XDG_STATE_HOME");
        // The warmed download and its streamed completion are
        // designated recovery requests like the warm listing:
        // bound-exhausted ordinary downloads are refused
        // locally, recovery downloads run.
        let server = SessionServer::serve(vec![
            session_response(200, None),
            session_response(401, None),
            session_response(401, None),
            session_response(401, None),
            session_response(200, None),
            session_response(401, None),
            session_response(401, None),
            session_response(401, None),
            session_response(200, None),
        ]);
        let url = server.url();
        let client = UreqClient::new(Timeout::default()).unwrap();
        client.get_with(&url, &basic("alice")).unwrap();
        for _ in 0..3 {
            let _ = client.get_with(&url, &basic("alice")).unwrap_err();
        }
        let err = client.get_bytes(&url, &basic("alice")).unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        assert_eq!(
            client.get_bytes_recovery(&url, &basic("alice")).unwrap(),
            b"ok"
        );
        for _ in 0..3 {
            let _ = client.get_with(&url, &basic("alice")).unwrap_err();
        }
        let dir = crate::obs::test_support::TestTempDir::new("auth-breaker-recovery-file");
        let path = dir.0.join("download.bin");
        let err = client
            .get_to_file(&url, &basic("alice"), &path)
            .unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        assert_eq!(
            client
                .get_to_file_recovery(&url, &basic("alice"), &path)
                .unwrap(),
            2
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"ok");
        let requests = server.requests();
        assert_eq!(requests.len(), 9, "{requests:?}");
    }

    #[test]
    fn auth_breaker_capped_recovery_downloads_run_past_the_bound() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::remove("XDG_STATE_HOME");
        // The capped twins carry the same recovery designation
        // as the uncapped downloads: bound-exhausted plain
        // capped reads are refused locally, the capped recovery
        // reads run. Without the designation the warmed dep
        // download and its streamed completion would fail at
        // the bound the warm already recovered past.
        let server = SessionServer::serve(vec![
            session_response(200, None),
            session_response(401, None),
            session_response(401, None),
            session_response(401, None),
            session_response(200, None),
            session_response(401, None),
            session_response(401, None),
            session_response(401, None),
            session_response(200, None),
        ]);
        let url = server.url();
        let client = UreqClient::new(Timeout::default()).unwrap();
        client.get_with(&url, &basic("alice")).unwrap();
        for _ in 0..3 {
            let _ = client.get_with(&url, &basic("alice")).unwrap_err();
        }
        let err = client
            .get_bytes_capped(&url, &basic("alice"), 16)
            .unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        assert_eq!(
            client
                .get_bytes_capped_recovery(&url, &basic("alice"), 16)
                .unwrap(),
            b"ok"
        );
        for _ in 0..3 {
            let _ = client.get_with(&url, &basic("alice")).unwrap_err();
        }
        let dir = crate::obs::test_support::TestTempDir::new("auth-breaker-capped-recovery-file");
        let path = dir.0.join("download.bin");
        let err = client
            .get_to_file_capped(&url, &basic("alice"), &path, 16)
            .unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        assert_eq!(
            client
                .get_to_file_capped_recovery(&url, &basic("alice"), &path, 16)
                .unwrap(),
            2
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"ok");
        let requests = server.requests();
        assert_eq!(requests.len(), 9, "{requests:?}");
    }

    #[test]
    fn corrupt_auth_breaker_state_fails_closed_before_any_request() {
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-corrupt");
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::set("XDG_STATE_HOME", state.0.to_str().unwrap());
        let server = CountingServer::serve_status("bad credentials", 401);
        let url = server.url();
        let first = UreqClient::new(Timeout::default()).unwrap();
        let _ = first.get_with(&url, &basic("alice")).unwrap_err();
        drop(first);
        let breaker_dir = state.0.join("geectl").join("auth-breaker");
        let breaker_file = std::fs::read_dir(&breaker_dir)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .find(|path| path.extension().is_some_and(|ext| ext == "json"))
            .expect("persisted breaker file");
        std::fs::write(&breaker_file, "not json").unwrap();
        let second = UreqClient::new(Timeout::default()).unwrap();
        let err = second.get_with(&url, &basic("alice")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains(&breaker_file.display().to_string()),
            "{}",
            err.context
        );
        assert_eq!(server.hits(), 1, "no request after the corrupt state");
    }

    #[test]
    fn auth_breaker_probes_once_after_the_cooldown_and_clears_on_success() {
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-cooldown");
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::set("XDG_STATE_HOME", state.0.to_str().unwrap());
        let server = SessionServer::serve(vec![
            session_response(401, None),
            session_response(200, None),
            session_response(200, None),
        ]);
        let url = server.url();
        let first = UreqClient::new(Timeout::default()).unwrap();
        let _ = first.get_with(&url, &basic("alice")).unwrap_err();
        drop(first);
        // Move the persisted trip into the past: the cooldown
        // has elapsed, so the next client probes once.
        let breaker_dir = state.0.join("geectl").join("auth-breaker");
        let breaker_file = std::fs::read_dir(&breaker_dir)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .find(|path| path.extension().is_some_and(|ext| ext == "json"))
            .expect("persisted breaker file");
        let mut stored: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&breaker_file).unwrap()).unwrap();
        stored["tripped_at_unix"] = serde_json::json!(1);
        stored["tripped_at_nanos"] = serde_json::json!(1_000_000_000u64);
        stored["tripped_until_unix"] = serde_json::json!(3601);
        std::fs::write(&breaker_file, stored.to_string()).unwrap();
        let second = UreqClient::new(Timeout::default()).unwrap();
        second.get_with(&url, &basic("alice")).unwrap();
        // The success cleared the trip: the next request runs.
        second.get_with(&url, &basic("alice")).unwrap();
        assert!(
            !breaker_file.exists(),
            "a proven credential clears its persisted trip"
        );
        let requests = server.requests();
        assert_eq!(requests.len(), 3, "{requests:?}");
    }

    #[test]
    fn auth_breaker_covers_mirror_downloads() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::remove("XDG_STATE_HOME");
        let server = CountingServer::serve_status("bad credentials", 401);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        let dir = crate::obs::test_support::TestTempDir::new("auth-breaker-mirror");
        let path = dir.0.join("download.bin");
        let err = client
            .get_to_file_mirror(&url, &basic("alice"), &path, 1024)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(server.hits(), 1);
        let err = client.get_with(&url, &basic("alice")).unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        assert_eq!(server.hits(), 1, "the mirror 401 trips the shared breaker");
    }

    #[test]
    fn auth_breaker_trips_on_the_basic_retry_after_a_cookie_401() {
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-cookie");
        let _opt_in = RestoreVar::set("GEECTL_OBS_SESSION_COOKIE", "1");
        let _xdg = RestoreVar::set("XDG_STATE_HOME", state.0.to_str().unwrap());
        // The first client proves the credential and persists
        // the session cookie. The second client's cookie is
        // refused and its Basic retry is refused too: the
        // password itself was rejected, with no proven success
        // in that process, so the trip persists and a third
        // client is refused locally.
        let server = SessionServer::serve(vec![
            session_response(200, Some("openSUSE_session=stale; Path=/; HttpOnly")),
            session_response(401, None),
            session_response(401, None),
        ]);
        let url = server.url();
        let first = UreqClient::new(Timeout::default()).unwrap();
        first.get_with(&url, &basic("alice")).unwrap();
        drop(first);
        let second = UreqClient::new(Timeout::default()).unwrap();
        let err = second.get_with(&url, &basic("alice")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        drop(second);
        let third = UreqClient::new(Timeout::default()).unwrap();
        let err = third.get_with(&url, &basic("alice")).unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        let requests = server.requests();
        assert_eq!(requests.len(), 3, "{requests:?}");
        assert!(
            request_header(&requests[1], "cookie").is_some(),
            "the second client presented the persisted cookie"
        );
        assert!(
            request_header(&requests[2], "authorization").is_some_and(|v| v.starts_with("Basic ")),
            "the retry presented the password the breaker then tripped on"
        );
    }

    #[test]
    fn auth_breaker_cookie_success_lets_the_warm_listing_run_after_a_binary_401() {
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-cookie-warm");
        let _opt_in = RestoreVar::set("GEECTL_OBS_SESSION_COOKIE", "1");
        let _xdg = RestoreVar::set("XDG_STATE_HOME", state.0.to_str().unwrap());
        // The first client proves the credential and persists
        // the session cookie. In the second process the cookie
        // buildinfo read succeeds, the unfetched binary is
        // refused on both the cookie and the Basic retry, and
        // the warm listing that follows must still run: the
        // cookie success proved the session, so the binary's
        // Basic 401 is resource-specific and must not trip
        // the breaker before the warm. The download after the
        // warm then succeeds.
        let server = SessionServer::serve(vec![
            session_response(200, Some("openSUSE_session=live; Path=/; HttpOnly")),
            session_response(200, None),
            session_response(401, None),
            session_response(401, None),
            session_response(200, None),
            session_response(200, None),
        ]);
        let url = server.url();
        let first = UreqClient::new(Timeout::default()).unwrap();
        first.get_with(&url, &basic("alice")).unwrap();
        drop(first);
        let second = UreqClient::new(Timeout::default()).unwrap();
        // Cookie buildinfo read.
        second.get_with(&url, &basic("alice")).unwrap();
        // Binary: cookie 401, Basic retry 401.
        let err = second.get_with(&url, &basic("alice")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        // Warm listing, then the download.
        second.get_with(&url, &basic("alice")).unwrap();
        second.get_with(&url, &basic("alice")).unwrap();
        drop(second);
        let requests = server.requests();
        assert_eq!(requests.len(), 6, "{requests:?}");
        assert!(
            request_header(&requests[1], "cookie").is_some(),
            "the buildinfo read presented the persisted cookie"
        );
        assert!(
            request_header(&requests[2], "cookie").is_some(),
            "the binary first presented the cookie"
        );
        assert!(
            request_header(&requests[3], "authorization").is_some_and(|v| v.starts_with("Basic ")),
            "the binary retry presented the password"
        );
    }

    #[test]
    fn auth_breaker_does_not_trip_on_407() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::remove("XDG_STATE_HOME");
        // A 407 is the proxy refusing its own credentials, not
        // the origin refusing this credential: it never trips.
        let server = CountingServer::serve_status("proxy auth", 407);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        let _ = client.get_with(&url, &basic("alice")).unwrap_err();
        let _ = client.get_with(&url, &basic("alice")).unwrap_err();
        assert_eq!(server.hits(), 2);
    }

    #[test]
    fn auth_breaker_refusal_carries_the_remaining_cooldown() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::remove("XDG_STATE_HOME");
        let server = CountingServer::serve_status("bad credentials", 401);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        let _ = client.get_with(&url, &basic("alice")).unwrap_err();
        let err = client.get_with(&url, &basic("alice")).unwrap_err();
        // No response produced the refusal, so no status rides
        // it; the retry-after signal carries the cooldown so a
        // cadence caller does not re-ask sooner.
        assert_eq!(err.status(), None);
        let wait = err.retry_after().expect("remaining cooldown");
        assert!(wait <= std::time::Duration::from_secs(3600), "{wait:?}");
        assert!(wait > std::time::Duration::from_secs(3500), "{wait:?}");
        assert!(
            err.remediation().contains("changed credential"),
            "{}",
            err.remediation()
        );
    }

    #[test]
    fn auth_breaker_retrips_when_the_cooldown_probe_is_rejected() {
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-retrip");
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::set("XDG_STATE_HOME", state.0.to_str().unwrap());
        let server = CountingServer::serve_status("bad credentials", 401);
        let url = server.url();
        let first = UreqClient::new(Timeout::default()).unwrap();
        let _ = first.get_with(&url, &basic("alice")).unwrap_err();
        drop(first);
        let breaker_dir = state.0.join("geectl").join("auth-breaker");
        let breaker_file = std::fs::read_dir(&breaker_dir)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .find(|path| path.extension().is_some_and(|ext| ext == "json"))
            .expect("persisted breaker file");
        let mut stored: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&breaker_file).unwrap()).unwrap();
        stored["tripped_at_unix"] = serde_json::json!(1);
        stored["tripped_at_nanos"] = serde_json::json!(1_000_000_000u64);
        stored["tripped_until_unix"] = serde_json::json!(3601);
        std::fs::write(&breaker_file, stored.to_string()).unwrap();
        // The expired trip probes once; the fresh 401 re-trips
        // and the next client is refused locally again.
        let second = UreqClient::new(Timeout::default()).unwrap();
        let _ = second.get_with(&url, &basic("alice")).unwrap_err();
        assert_eq!(server.hits(), 2, "one probe after the cooldown");
        drop(second);
        let third = UreqClient::new(Timeout::default()).unwrap();
        let err = third.get_with(&url, &basic("alice")).unwrap_err();
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        assert_eq!(server.hits(), 2, "the re-trip sends nothing");
    }

    #[test]
    fn planted_auth_breaker_state_cannot_block_forever_or_borrow_a_credential() {
        let state = crate::obs::test_support::TestTempDir::new("auth-breaker-planted");
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::set("XDG_STATE_HOME", state.0.to_str().unwrap());
        let server = CountingServer::serve_status("bad credentials", 401);
        let url = server.url();
        let first = UreqClient::new(Timeout::default()).unwrap();
        let _ = first.get_with(&url, &basic("alice")).unwrap_err();
        drop(first);
        let breaker_dir = state.0.join("geectl").join("auth-breaker");
        let breaker_file = std::fs::read_dir(&breaker_dir)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .find(|path| path.extension().is_some_and(|ext| ext == "json"))
            .expect("persisted breaker file");
        let original = std::fs::read_to_string(&breaker_file).unwrap();
        // A window longer than one cooldown is corrupt state,
        // not a longer block.
        let mut stored: serde_json::Value = serde_json::from_str(&original).unwrap();
        stored["tripped_until_unix"] = serde_json::json!(9_999_999_999u64);
        std::fs::write(&breaker_file, stored.to_string()).unwrap();
        let second = UreqClient::new(Timeout::default()).unwrap();
        let err = second.get_with(&url, &basic("alice")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError, "{}", err.context);
        drop(second);
        // An envelope naming another login is corrupt state.
        let mut stored: serde_json::Value = serde_json::from_str(&original).unwrap();
        stored["username"] = serde_json::json!("mallory");
        std::fs::write(&breaker_file, stored.to_string()).unwrap();
        let third = UreqClient::new(Timeout::default()).unwrap();
        let err = third.get_with(&url, &basic("alice")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError, "{}", err.context);
        assert_eq!(server.hits(), 1, "planted state sends nothing");
    }

    /// A 401 carrying the OBS Signature challenge, with an
    /// optional `Set-Cookie`.
    fn signature_challenge_response(set_cookie: Option<&str>) -> String {
        signature_challenge_response_realm("Use your OBS account", set_cookie)
    }

    fn signature_challenge_response_realm(realm: &str, set_cookie: Option<&str>) -> String {
        let cookie = match set_cookie {
            Some(value) => format!("Set-Cookie: {value}\r\n"),
            None => String::new(),
        };
        format!(
            "HTTP/1.1 401 Error\r\nWWW-Authenticate: Signature realm=\"{realm}\",headers=\"(created)\"\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n{cookie}Connection: close\r\n\r\nok"
        )
    }

    /// Signature credentials for alice with a freshly generated
    /// key in `dir`; `None` when OpenSSH is unavailable, so the
    /// test skips instead of failing on a host without it.
    fn signature_credentials(dir: &crate::obs::test_support::TestTempDir) -> Option<Credentials> {
        let key = dir.0.join("id_ed25519");
        let status = crate::env::command("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-C", "geectl-test", "-q", "-f"])
            .arg(&key)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .ok()?;
        status.success().then(|| Credentials::Signature {
            username: "alice".to_string(),
            key: crate::auth::SignatureKey::File(key),
        })
    }

    fn assert_signed(request: &str) {
        let auth = request_header(request, "authorization").expect("signed request");
        assert!(
            auth.starts_with(
                "Signature keyId=\"alice\",algorithm=\"ssh\",headers=\"(created)\",created="
            ),
            "{auth}"
        );
        assert!(auth.contains(",signature=\""), "{auth}");
    }

    #[test]
    fn signature_challenge_is_answered_and_the_realm_remembered() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let dir = crate::obs::test_support::TestTempDir::new("signature-challenge");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        let server = SessionServer::serve(vec![
            // The unsigned first attempt draws the challenge;
            // its anonymous cookie must not be stored.
            signature_challenge_response(Some("openSUSE_session=anon; Path=/")),
            session_response(200, None),
            session_response(200, None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        client.get_with(&url, &credentials).unwrap();
        // The realm is remembered: the next request signs
        // proactively, with no 401 first and no cookie.
        client.get_with(&url, &credentials).unwrap();
        let requests = server.requests();
        assert_eq!(requests.len(), 3, "{requests:?}");
        assert_eq!(request_header(&requests[0], "authorization"), None);
        assert_signed(&requests[1]);
        assert_signed(&requests[2]);
        assert_eq!(request_header(&requests[2], "cookie"), None);
    }

    #[test]
    fn signature_challenge_on_post_retries_once_and_a_second_401_fails_closed() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let dir = crate::obs::test_support::TestTempDir::new("signature-post");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        let server = SessionServer::serve(vec![
            signature_challenge_response(None),
            session_response(200, None),
            // A fresh challenge on the signed retry: answered
            // once from the fresh challenge, then the second
            // 401 is the credential's own failure.
            signature_challenge_response(None),
            signature_challenge_response(None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        // The 401 refused the POST before it ran, so the
        // signed retry re-sends the identical body once.
        client.post(&url, "<request/>", &credentials).unwrap();
        let err = client.post(&url, "<request/>", &credentials).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        let requests = server.requests();
        assert_eq!(requests.len(), 4, "{requests:?}");
        assert!(requests[0].starts_with("POST "));
        assert_eq!(request_header(&requests[0], "authorization"), None);
        assert!(requests[0].ends_with("<request/>"), "{}", requests[0]);
        assert_signed(&requests[1]);
        assert!(requests[1].ends_with("<request/>"), "{}", requests[1]);
        assert_signed(&requests[2]);
        assert_signed(&requests[3]);
    }

    #[test]
    fn signature_challenge_is_not_answered_by_other_credentials() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let dir = crate::obs::test_support::TestTempDir::new("signature-other");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        // Basic credentials never fall back to signing.
        let server = SessionServer::serve(vec![signature_challenge_response(None)]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let err = client.get_with(&server.url(), &basic("alice")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(server.requests().len(), 1);
        // Signature credentials never answer a Basic-only
        // challenge.
        let basic_challenge = "HTTP/1.1 401 Error\r\nWWW-Authenticate: Basic realm=\"Use your OBS account\"\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string();
        let server = SessionServer::serve(vec![basic_challenge]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let err = client.get_with(&server.url(), &credentials).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            err.context.contains("without a Signature challenge"),
            "{}",
            err.context
        );
        assert_eq!(server.requests().len(), 1);
    }

    #[test]
    fn signature_session_cookie_replaces_signing_and_drops_on_401() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let dir = crate::obs::test_support::TestTempDir::new("signature-cookie");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        let server = SessionServer::serve(vec![
            signature_challenge_response(None),
            // The signed response's session cookie is stored.
            session_response(200, Some("openSUSE_session=abc123; Path=/; HttpOnly")),
            session_response(200, None),
            // The cookie is refused: dropped, and the retry
            // signs proactively with the remembered realm.
            session_response(401, None),
            session_response(200, None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        client.get_with(&url, &credentials).unwrap();
        client.get_with(&url, &credentials).unwrap();
        client.get_with(&url, &credentials).unwrap();
        let requests = server.requests();
        assert_eq!(requests.len(), 5, "{requests:?}");
        assert_signed(&requests[1]);
        assert_eq!(
            request_header(&requests[2], "cookie").as_deref(),
            Some("openSUSE_session=abc123")
        );
        assert_eq!(request_header(&requests[2], "authorization"), None);
        assert_eq!(
            request_header(&requests[3], "cookie").as_deref(),
            Some("openSUSE_session=abc123")
        );
        assert_signed(&requests[4]);
        assert_eq!(request_header(&requests[4], "cookie"), None);
    }

    #[test]
    fn signature_challenge_covers_the_mirror_first_hop() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let dir = crate::obs::test_support::TestTempDir::new("signature-mirror");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        let server = SessionServer::serve(vec![
            signature_challenge_response(None),
            session_response(200, None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let path = dir.0.join("download.bin");
        let written = client
            .get_to_file_mirror(&server.url(), &credentials, &path, 1024)
            .unwrap();
        assert_eq!(written, 2);
        let requests = server.requests();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert_eq!(request_header(&requests[0], "authorization"), None);
        assert_signed(&requests[1]);
    }

    #[test]
    fn signature_signed_401_trips_the_breaker_and_the_challenge_does_not() {
        let state = crate::obs::test_support::TestTempDir::new("signature-breaker");
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::set("XDG_STATE_HOME", state.0.to_str().unwrap());
        let dir = crate::obs::test_support::TestTempDir::new("signature-breaker-key");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        let server = SessionServer::serve(vec![
            // The unsigned attempt's 401 is the challenge: it
            // must not trip the breaker before the signed retry
            // is even sent.
            signature_challenge_response(None),
            // The signed retry is refused: that 401 trips.
            signature_challenge_response(None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        let err = client.get_with(&url, &credentials).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        // The next call is refused locally: nothing reaches
        // the wire.
        let err = client.get_with(&url, &credentials).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(err.context.contains("circuit breaker"), "{}", err.context);
        let requests = server.requests();
        assert_eq!(requests.len(), 2, "{requests:?}");
        assert_eq!(request_header(&requests[0], "authorization"), None);
        assert_signed(&requests[1]);
    }

    #[test]
    fn signature_new_realm_challenge_does_not_trip_the_breaker() {
        let state = crate::obs::test_support::TestTempDir::new("signature-realm-breaker");
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::set("XDG_STATE_HOME", state.0.to_str().unwrap());
        let dir = crate::obs::test_support::TestTempDir::new("signature-realm-breaker-key");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        let server = SessionServer::serve(vec![
            // First challenge: the realm is cached, but the
            // signed retry's 404 leaves the credential unproven.
            signature_challenge_response_realm("realm-one", None),
            session_response(404, None),
            // The proactive signed request is challenged with a
            // new realm; consuming that challenge is not a
            // credential rejection, and the signed retry's 404
            // must not leave a breaker trip behind.
            signature_challenge_response_realm("realm-two", None),
            session_response(404, None),
            session_response(200, None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        let err = client.get_with(&url, &credentials).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        let err = client.get_with(&url, &credentials).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        // The next request reaches the server instead of being
        // refused locally by a trip the challenge recorded.
        client.get_with(&url, &credentials).unwrap();
        let requests = server.requests();
        assert_eq!(requests.len(), 5, "{requests:?}");
        assert_signed(&requests[2]);
        assert_signed(&requests[3]);
        assert_signed(&requests[4]);
    }

    #[test]
    fn signature_new_realm_challenge_on_post_does_not_trip_the_breaker() {
        // The single-attempt executor orders challenge
        // consumption before breaker recording like the retry
        // executor: a realm rotation on a proactive signed POST
        // is not a credential rejection.
        let state = crate::obs::test_support::TestTempDir::new("signature-realm-post-breaker");
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::set("XDG_STATE_HOME", state.0.to_str().unwrap());
        let dir = crate::obs::test_support::TestTempDir::new("signature-realm-post-key");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        let server = SessionServer::serve(vec![
            signature_challenge_response_realm("realm-one", None),
            session_response(404, None),
            signature_challenge_response_realm("realm-two", None),
            session_response(404, None),
            session_response(200, None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        let err = client.post(&url, "<request/>", &credentials).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        let err = client.post(&url, "<request/>", &credentials).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        client.post(&url, "<request/>", &credentials).unwrap();
        let requests = server.requests();
        assert_eq!(requests.len(), 5, "{requests:?}");
        assert_signed(&requests[2]);
        assert_signed(&requests[4]);
    }

    #[test]
    fn signature_new_realm_challenge_on_mirror_does_not_trip_the_breaker() {
        // The mirror hop orders challenge consumption before
        // breaker recording like the other executors.
        let state = crate::obs::test_support::TestTempDir::new("signature-realm-mirror-breaker");
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let _xdg = RestoreVar::set("XDG_STATE_HOME", state.0.to_str().unwrap());
        let dir = crate::obs::test_support::TestTempDir::new("signature-realm-mirror-key");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        let server = SessionServer::serve(vec![
            signature_challenge_response_realm("realm-one", None),
            session_response(404, None),
            signature_challenge_response_realm("realm-two", None),
            session_response(404, None),
            session_response(200, None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url();
        for name in ["one.bin", "two.bin"] {
            let err = client
                .get_to_file_mirror(&url, &credentials, &dir.0.join(name), 1024)
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::NotFound);
        }
        let written = client
            .get_to_file_mirror(&url, &credentials, &dir.0.join("three.bin"), 1024)
            .unwrap();
        assert_eq!(written, 2);
        assert_eq!(server.requests().len(), 5);
    }

    #[test]
    fn signature_unsigned_success_is_refused_not_served_anonymously() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let dir = crate::obs::test_support::TestTempDir::new("signature-anonymous");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        // A server that answers the unsigned first request with
        // success and no challenge serves the anonymous view;
        // the credential was never presented, so the call fails
        // closed instead of returning it.
        let server = SessionServer::serve(vec![session_response(200, None)]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let err = client.get_with(&server.url(), &credentials).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            err.context.contains("without a Signature challenge"),
            "{}",
            err.context
        );
        assert_eq!(server.requests().len(), 1);
        assert!(
            !err.may_have_applied(),
            "a refused read applied nothing: {err}"
        );
    }

    #[test]
    fn signature_unsigned_mutation_success_carries_may_have_applied() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let dir = crate::obs::test_support::TestTempDir::new("signature-anonymous-mutation");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        // An unsigned mutation answered 2xx was served
        // anonymously and applied: the refusal must carry the
        // may-have-applied signal, on every mutation method, so
        // recovery probes instead of assuming nothing happened.
        let client = UreqClient::new(Timeout::default()).unwrap();
        let server = SessionServer::serve(vec![session_response(200, None)]);
        let err = client
            .put(&server.url(), "<project/>", &credentials)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            err.may_have_applied(),
            "an unsigned PUT answered 200 applied anonymously: {err}"
        );
        let server = SessionServer::serve(vec![session_response(200, None)]);
        let err = client
            .post(&server.url(), "<project/>", &credentials)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            err.may_have_applied(),
            "an unsigned POST answered 200 applied anonymously: {err}"
        );
        let server = SessionServer::serve(vec![session_response(200, None)]);
        let err = client
            .patch_json_with(&server.url(), "{}", &credentials)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            err.may_have_applied(),
            "an unsigned PATCH answered 200 applied anonymously: {err}"
        );
        let server = SessionServer::serve(vec![session_response(200, None)]);
        let err = client.delete(&server.url(), &credentials).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            err.may_have_applied(),
            "an unsigned DELETE answered 200 applied anonymously: {err}"
        );
    }

    #[test]
    fn signature_unsigned_mutation_ambiguous_status_carries_may_have_applied() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let dir = crate::obs::test_support::TestTempDir::new("signature-anonymous-ambiguous");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        let client = UreqClient::new(Timeout::default()).unwrap();
        // A 5xx on the unsigned attempt leaves the outcome
        // unknown, like a signed PUT's 5xx: the signal rides.
        let server = SessionServer::serve(vec![session_response(500, None)]);
        let err = client
            .put(&server.url(), "<project/>", &credentials)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            err.may_have_applied(),
            "an unsigned PUT answered 500 may have applied: {err}"
        );
        assert_eq!(server.requests().len(), 1);
        // A definitive refusal proves nothing applied: no signal.
        let server = SessionServer::serve(vec![session_response(403, None)]);
        let err = client
            .put(&server.url(), "<project/>", &credentials)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            !err.may_have_applied(),
            "an unsigned PUT answered 403 applied nothing: {err}"
        );
        assert_eq!(server.requests().len(), 1);
    }

    fn rate_limited_response(retry_after: u64) -> String {
        format!(
            "HTTP/1.1 429 Error\r\nRetry-After: {retry_after}\r\nContent-Length: 2\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nok"
        )
    }

    #[test]
    fn signature_unsigned_read_429_retries_then_answers_the_challenge() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let dir = crate::obs::test_support::TestTempDir::new("signature-429-read");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        // A 429 before the first challenge is throttling, not an
        // auth refusal: the read retries unsigned after the named
        // wait, draws the challenge, and answers it signed.
        let server = SessionServer::serve(vec![
            rate_limited_response(0),
            signature_challenge_response(None),
            session_response(200, None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        client.get_with(&server.url(), &credentials).unwrap();
        let requests = server.requests();
        assert_eq!(requests.len(), 3, "{requests:?}");
        assert_eq!(request_header(&requests[0], "authorization"), None);
        assert_eq!(request_header(&requests[1], "authorization"), None);
        assert_signed(&requests[2]);
    }

    #[test]
    fn signature_unsigned_read_exhausted_429_keeps_rate_limited_and_retry_after() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let dir = crate::obs::test_support::TestTempDir::new("signature-429-exhausted");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        // Every unsigned attempt throttled: the retry budget
        // exhausts and the final error is the throttling signal
        // itself, with its Retry-After, not an auth failure.
        let server = SessionServer::serve(vec![
            rate_limited_response(0),
            rate_limited_response(0),
            rate_limited_response(0),
            rate_limited_response(0),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let err = client.get_with(&server.url(), &credentials).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::RateLimited);
        assert_eq!(err.status(), Some(429));
        assert_eq!(err.retry_after(), Some(std::time::Duration::ZERO));
        assert!(
            !err.may_have_applied(),
            "a refused read applied nothing: {err}"
        );
        assert_eq!(server.requests().len(), 4);
    }

    #[test]
    fn signature_unsigned_read_transient_500_retries_then_answers_the_challenge() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let dir = crate::obs::test_support::TestTempDir::new("signature-500-read");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        let server = SessionServer::serve(vec![
            session_response(500, None),
            signature_challenge_response(None),
            session_response(200, None),
        ]);
        let client = UreqClient::new(Timeout::default()).unwrap();
        client.get_with(&server.url(), &credentials).unwrap();
        let requests = server.requests();
        assert_eq!(requests.len(), 3, "{requests:?}");
        assert_eq!(request_header(&requests[0], "authorization"), None);
        assert_eq!(request_header(&requests[1], "authorization"), None);
        assert_signed(&requests[2]);
    }

    #[test]
    fn signature_unsigned_mutation_429_keeps_rate_limited_without_replay() {
        let _opt_in = RestoreVar::remove("GEECTL_OBS_SESSION_COOKIE");
        let dir = crate::obs::test_support::TestTempDir::new("signature-429-mutation");
        let Some(credentials) = signature_credentials(&dir) else {
            return;
        };
        let client = UreqClient::new(Timeout::default()).unwrap();
        // A throttled POST was refused before it ran: the error
        // is RateLimited with its Retry-After, carries no
        // may-have-applied signal, and is not replayed.
        let server = SessionServer::serve(vec![rate_limited_response(5)]);
        let err = client
            .post(&server.url(), "<request/>", &credentials)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::RateLimited);
        assert_eq!(err.status(), Some(429));
        assert_eq!(err.retry_after(), Some(std::time::Duration::from_secs(5)));
        assert!(!err.may_have_applied(), "a 429 applied nothing: {err}");
        assert_eq!(server.requests().len(), 1);
        // The mirror read is single-attempt: a throttled first
        // hop returns the same signal for the caller's cadence.
        let server = SessionServer::serve(vec![rate_limited_response(5)]);
        let path = dir.0.join("download.bin");
        let err = client
            .get_to_file_mirror(&server.url(), &credentials, &path, 1024)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::RateLimited);
        assert_eq!(err.retry_after(), Some(std::time::Duration::from_secs(5)));
        assert_eq!(server.requests().len(), 1);
    }

    /// A recorded request with the Authorization header value
    /// redacted, for assert messages: the raw request carries the
    /// fixture token, which must not be printed on failure.
    fn redact_authorization(request: &str) -> String {
        request
            .lines()
            .map(|l| {
                if l.to_ascii_lowercase().starts_with("authorization:") {
                    "Authorization: [redacted]"
                } else {
                    l
                }
            })
            .collect::<Vec<_>>()
            .join("\r\n")
    }

    #[test]
    fn post_json_does_not_retry_transient_failures() {
        // A 429 or a 500 must surface after exactly one attempt:
        // post_json is documented single-attempt, and a retried
        // POST could create the resource twice. The kind stays
        // specific: a 429 is a rate limit, a 500 a server fault.
        let client = UreqClient::with_auth(Timeout::default(), None).unwrap();
        for (status, kind) in [(429, ErrorKind::RateLimited), (500, ErrorKind::ServerError)] {
            let server = CountingServer::serve_status("error", status);
            let err = client.post_json(&server.url(), "{}").unwrap_err();
            assert_eq!(err.kind(), kind, "status {status}");
            assert_eq!(server.hits(), 1, "status {status}: exactly one attempt");
        }
    }

    /// The exact 403 body the OBS search returns when a search
    /// exceeds its configured result limit (captured live from
    /// api.opensuse.org, superseded Factory search).
    const SEARCH_RESULT_LIMIT_BODY: &str = "<status code=\"search_results_exceed_configured_limit\">\n  <summary>The number of results returned by the performed search exceeds the configured limit.</summary>\n</status>";

    #[test]
    fn get_result_limit_403_reports_result_limit() {
        let server = LoopbackServer::serve_status(SEARCH_RESULT_LIMIT_BODY, 403);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let err = client.get(&server.url()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResultLimitExceeded);
        assert_eq!(err.exit_code(), 23);
    }

    #[test]
    fn get_auth_403_still_reports_auth_failed() {
        let server = LoopbackServer::serve_status(
            "<status code=\"forbidden\"><summary>no</summary></status>",
            403,
        );
        let client = UreqClient::new(Timeout::default()).unwrap();
        let err = client.get(&server.url()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
    }

    #[test]
    fn failed_request_never_echoes_an_encoded_credentialed_match() {
        // A search request embeds the scmsync prefix percent-encoded
        // in the match expression: the HTTP layer sanitizes the outer
        // URL, but the credential inside the encoded value must
        // redact too. A 404 returns without retry, so one attempt
        // proves the failed-request path (not just malformed bodies).
        // The prefix takes six forms — scheme, scheme-relative, and
        // schemeless, plus a `!` in the password (schemeless and
        // single-slash) and a plain single-slash form — and the
        // marker must be absent from the error context, the Debug
        // rendering, and the debug channel for every one of them.
        for prefix in [
            "https%3A%2F%2Fuser%3AMARKER%40github.com%2FopenSUSE%2F",
            "%2F%2Fuser%3AMARKER%40github.com%2FopenSUSE%2F",
            "user%3AMARKER%40github.com%2FopenSUSE%2F",
            "user%3Apa%21MARKER%40github.com%2FopenSUSE%2F",
            "https%3A%2Fuser%3Apa%21MARKER%40github.com%2FopenSUSE%2F",
            "https%3A%2Fuser%3AMARKER%40github.com%2FopenSUSE%2F",
        ] {
            let server = LoopbackServer::serve_status("not found", 404);
            let (debug, lines) = Debug::captured(true, false);
            let client = UreqClient::new(Timeout::default())
                .unwrap()
                .with_debug(debug);
            let url = format!(
                "{}?match=starts-with%28scmsync%2C%27{}%27%29",
                server.url(),
                prefix
            );
            let err = client.get(&url).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::NotFound, "prefix {prefix}");
            assert!(!err.context.contains("MARKER"), "{}", err.context);
            assert!(err.context.contains("match=[redacted]"), "{}", err.context);
            assert!(err.context.contains("127.0.0.1"), "{}", err.context);
            assert!(
                !format!("{err:?}").contains("MARKER"),
                "debug rendering must not echo the marker: {err:?}"
            );
            let debug_lines = take_debug_lines(&lines).join("\n");
            assert!(
                !debug_lines.is_empty(),
                "a debug attempt line must exist for the failed request"
            );
            assert!(
                !debug_lines.contains("MARKER"),
                "debug channel must not echo the marker: {debug_lines}"
            );
            // The request itself is never redacted: the server must
            // have received the original encoded prefix verbatim.
            let recorded = server.request().expect("server saw the request");
            assert!(
                recorded.contains(prefix),
                "request must retain its original value: {recorded}"
            );
        }
    }

    #[test]
    fn failed_request_never_echoes_package_project_xpath_match() {
        // The package/project search embeds the term
        // in a `contains(@name,'...')` XPath, so the first `@` in
        // the match expression precedes the credential's colon.
        // The wire request keeps the original encoded term while
        // the error, its Debug rendering, and the debug channel
        // must omit the marker.
        for prefix in [
            "user%3Apa%21MARKER%40host",
            "user%3AMARKER%40host",
            // A `=` and a second colon inside the
            // password (`user:MARKER=foo:bar@host`).
            "user%3AMARKER%3Dfoo%3Abar%40host",
        ] {
            let server = LoopbackServer::serve_status("not found", 404);
            let (debug, lines) = Debug::captured(true, false);
            let client = UreqClient::new(Timeout::default())
                .unwrap()
                .with_debug(debug);
            let url = format!(
                "{}?match=contains%28%40name%2C%27{}%27%29%20or%20contains%28title%2C%27{}%27%29",
                server.url(),
                prefix,
                prefix
            );
            let err = client.get(&url).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::NotFound, "prefix {prefix}");
            assert!(!err.context.contains("MARKER"), "{}", err.context);
            assert!(err.context.contains("match=[redacted]"), "{}", err.context);
            assert!(err.context.contains("127.0.0.1"), "{}", err.context);
            assert!(
                !format!("{err:?}").contains("MARKER"),
                "debug rendering must not echo the marker: {err:?}"
            );
            let debug_lines = take_debug_lines(&lines).join("\n");
            assert!(
                !debug_lines.is_empty(),
                "a debug attempt line must exist for the failed request"
            );
            assert!(
                !debug_lines.contains("MARKER"),
                "debug channel must not echo the marker: {debug_lines}"
            );
            let recorded = server.request().expect("server saw the request");
            assert!(
                recorded.contains(prefix),
                "request must retain its original value: {recorded}"
            );
        }
    }

    #[test]
    fn failed_request_never_echoes_bracketed_password_match() {
        // A `(` in the password must
        // redact in the HTTP error path while the wire request keeps
        // its original value.
        let server = LoopbackServer::serve_status("not found", 404);
        let (debug, lines) = Debug::captured(true, false);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        let prefix = "user%3Apa%28MARKER%40host";
        let url = format!(
            "{}?match=starts-with%28scmsync%2C%27{}%27%29",
            server.url(),
            prefix
        );
        let err = client.get(&url).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(!err.context.contains("MARKER"), "{}", err.context);
        assert!(err.context.contains("match=[redacted]"), "{}", err.context);
        assert!(
            !format!("{err:?}").contains("MARKER"),
            "debug rendering must not echo the marker: {err:?}"
        );
        let debug_lines = take_debug_lines(&lines).join("\n");
        assert!(!debug_lines.contains("MARKER"), "{debug_lines}");
        let recorded = server.request().expect("server saw the request");
        assert!(
            recorded.contains(prefix),
            "request must retain its original value: {recorded}"
        );
    }

    #[test]
    fn failed_request_never_echoes_nested_credentialed_url_in_path() {
        // A credentialed URL nested
        // in the path of a schemeless request URL. The outer
        // sanitizer treated the nested `://` as the outer scheme
        // and copied the nested authority into the untouched head,
        // so the marker reached the error context. The wire request
        // keeps its original value.
        let server = LoopbackServer::serve_status("not found", 404);
        let (debug, lines) = Debug::captured(true, false);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        let nested = "https://user:MARKER@evil.example/x";
        let url = format!("{}/r/{nested}", server.url());
        let err = client.get(&url).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(!err.context.contains("MARKER"), "{}", err.context);
        assert!(
            err.context.contains("evil.example/x"),
            "sanitized nested host must still name the resource: {}",
            err.context
        );
        assert!(
            !format!("{err:?}").contains("MARKER"),
            "debug rendering must not echo the marker: {err:?}"
        );
        let debug_lines = take_debug_lines(&lines).join("\n");
        assert!(
            !debug_lines.contains("MARKER"),
            "debug channel must not echo the marker: {debug_lines}"
        );
        let recorded = server.request().expect("server saw the request");
        assert!(
            recorded.contains(nested),
            "request must retain its original value: {recorded}"
        );
    }

    #[test]
    fn post_result_limit_403_reports_result_limit() {
        let server = LoopbackServer::serve_status(SEARCH_RESULT_LIMIT_BODY, 403);
        let client = UreqClient::with_auth(Timeout::default(), None).unwrap();
        let err = client.post_json(&server.url(), "{}").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ResultLimitExceeded);
    }

    #[test]
    fn basic_auth_is_sent_as_authorization_header() {
        let server = LoopbackServer::serve("hello");
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Basic {
                username: "alice".to_string(),
                password: "s3cr3t".into(),
            }))),
        )
        .unwrap();
        assert_eq!(client.get(&server.url()).unwrap(), "hello");
        use base64::Engine;
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("alice:s3cr3t")
        );
        assert_eq!(server.authorization().as_deref(), Some(expected.as_str()));
    }

    #[test]
    fn get_requests_xml_from_the_api() {
        let server = LoopbackServer::serve("hello");
        let client = UreqClient::new(Timeout::default()).unwrap();
        assert_eq!(client.get(&server.url()).unwrap(), "hello");
        let request = server.request().expect("a request arrived");
        let headers = match request.split_once("\r\n\r\n") {
            Some((headers, _)) => headers,
            None => &request,
        };
        let accept = headers
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("accept:"))
            .map(|l| l["accept:".len()..].trim().to_string());
        assert_eq!(accept.as_deref(), Some("application/xml"));
    }

    #[test]
    fn bearer_auth_is_sent_as_authorization_header() {
        let server = LoopbackServer::serve("hello");
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Bearer {
                token: "tok3n".into(),
            }))),
        )
        .unwrap();
        assert_eq!(client.get(&server.url()).unwrap(), "hello");
        assert_eq!(server.authorization().as_deref(), Some("Bearer tok3n"));
    }

    #[test]
    fn get_with_headers_never_sends_credentials() {
        // The JSON fetch is public: even an authenticated client
        // sends no Authorization header to the forge/registry APIs.
        let server = LoopbackServer::serve("hello");
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Basic {
                username: "alice".to_string(),
                password: "s3cr3t".into(),
            }))),
        )
        .unwrap();
        assert_eq!(
            client
                .get_with_headers(&server.url(), &[("Accept", "application/json")])
                .unwrap(),
            "hello"
        );
        assert_eq!(server.authorization(), None);
    }

    #[test]
    fn get_with_headers_survives_a_failing_auth_seam() {
        // The fetch needs no credentials, so a failing seam must
        // not fail it: the seam is never consulted.
        struct FailingAuth;
        impl AuthProvider for FailingAuth {
            fn credentials(&self) -> Result<Credentials, GeectlError> {
                Err(GeectlError::new(ErrorKind::AuthFailed, "seam down"))
            }
        }
        let server = LoopbackServer::serve("hello");
        let client =
            UreqClient::with_auth(Timeout::default(), Some(Box::new(FailingAuth))).unwrap();
        assert_eq!(
            client
                .get_with_headers(&server.url(), &[("Accept", "application/json")])
                .unwrap(),
            "hello"
        );
    }

    #[test]
    fn post_json_sends_json_body_with_auth() {
        let server = LoopbackServer::serve("created");
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Bearer {
                token: "tok-123".into(),
            }))),
        )
        .unwrap();
        let body = "{\"name\":\"geectl-live\"}";
        assert_eq!(client.post_json(&server.url(), body).unwrap(), "created");
        let request = server.request().expect("server recorded the request");
        // Method, content type, body, and auth — all four must be
        // exactly what a Gitea create-repo call needs.
        assert!(
            request.starts_with("POST /test HTTP/1.1\r\n"),
            "POST method line wrong; request: {}",
            redact_authorization(&request)
        );
        assert!(
            request
                .lines()
                .any(|l| l.eq_ignore_ascii_case("content-type: application/json")),
            "POST must carry Content-Type: application/json; request: {}",
            redact_authorization(&request)
        );
        let (_, sent_body) = request.split_once("\r\n\r\n").expect("request has a body");
        assert_eq!(sent_body, body);
        assert!(
            request
                .lines()
                .any(|l| l.eq_ignore_ascii_case("authorization: Bearer tok-123")),
            "POST must carry the Bearer <redacted> request: {}",
            redact_authorization(&request)
        );
    }

    #[test]
    fn post_json_with_sends_the_explicit_credentials_not_the_seam() {
        // The split-brain case: the HTTP client was built with one
        // provider (the seam token) while the caller passes another.
        // The wire must carry the explicit credentials — a Gitea
        // fork authenticated as the seam token would fork as the
        // wrong account while every read/delete went as the caller.
        let server = LoopbackServer::serve("created");
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Bearer {
                token: "seam-token".into(),
            }))),
        )
        .unwrap();
        let body = "{\"name\":\"geectl-live\"}";
        let explicit = Credentials::Bearer {
            token: "explicit-token".into(),
        };
        assert_eq!(
            client
                .post_json_with(&server.url(), body, &explicit)
                .unwrap(),
            "created"
        );
        let request = server.request().expect("server recorded the request");
        assert!(
            request
                .lines()
                .any(|l| l.eq_ignore_ascii_case("authorization: Bearer explicit-token")),
            "POST must carry the explicit Bearer <redacted>, not the seam one; request: {}",
            redact_authorization(&request)
        );
        assert!(
            !request.contains("seam-token"),
            "the seam token must not reach the wire; request: {}",
            redact_authorization(&request)
        );
    }

    #[test]
    fn post_json_with_maps_409_to_already_exists() {
        let server = LoopbackServer::serve_status("already exists", 409);
        let client = UreqClient::with_auth(Timeout::default(), None).unwrap();
        let err = client
            .post_json_with(&server.url(), "{}", &Credentials::None)
            .expect_err("a 409 POST must fail");
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    }

    #[test]
    fn post_json_maps_404_to_not_found() {
        let server = LoopbackServer::serve_status("no such repo", 404);
        let client = UreqClient::with_auth(Timeout::default(), None).unwrap();
        let err = client
            .post_json(&server.url(), "{}")
            .expect_err("a 404 POST must fail");
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn post_json_maps_401_to_auth_failed() {
        // A 401 on a token POST fails closed after exactly one
        // attempt: no retry, and no fallback to another credential.
        // The token value reaches neither the error nor a debug line.
        let server = CountingServer::serve_status("bad token", 401);
        let (debug, lines) = Debug::captured(true, false);
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Bearer {
                token: "fixture-token".into(),
            }))),
        )
        .unwrap()
        .with_debug(debug);
        let err = client
            .post_json(&server.url(), "{}")
            .expect_err("a 401 POST must fail");
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(server.hits(), 1, "a token 401 makes exactly one attempt");
        assert!(!format!("{err}").contains("fixture-token"));
        let lines = take_debug_lines(&lines);
        assert!(!lines.iter().any(|l| l.contains("fixture-token")));
    }

    #[test]
    fn get_bearer_401_fails_closed_after_one_attempt() {
        // The no-fallback-on-401 rule, end to end: a GET with a
        // Bearer token that the server rejects with 401 fails with
        // AuthFailed after exactly one request — the client never
        // retries it, and never falls back to another credential.
        // The token value reaches neither the error nor a debug line.
        let server = CountingServer::serve_status("bad token", 401);
        let (debug, lines) = Debug::captured(true, false);
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Bearer {
                token: "fixture-token".into(),
            }))),
        )
        .unwrap()
        .with_debug(debug);
        let err = client.get(&server.url()).expect_err("a 401 GET must fail");
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert_eq!(server.hits(), 1, "a token 401 makes exactly one attempt");
        assert!(!format!("{err}").contains("fixture-token"));
        let lines = take_debug_lines(&lines);
        assert!(!lines.iter().any(|l| l.contains("fixture-token")));
    }

    #[test]
    fn post_json_over_non_loopback_http_is_refused() {
        // Cleartext http to a real host must never carry a credential —
        // the same transport guard as GET, for the mutation path.
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Bearer {
                token: "tok-123".into(),
            }))),
        )
        .unwrap();
        let err = client
            .post_json("http://example.com/api/v1/user/repos", "{}")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn ssh_key_credentials_are_refused_for_http() {
        // An SSH key alone cannot authenticate an HTTP request: a
        // configured credential that cannot authenticate this arm is
        // MissingCredentials per the boundary in error.rs, not
        // InvalidInput. The refusal happens before any network
        // traffic.
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::SshKey {
                path: std::path::PathBuf::from("/home/user/.ssh/id_ed25519"),
            }))),
        )
        .unwrap();
        let err = client.get("https://example.com/").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
    }

    #[test]
    fn credentials_over_non_loopback_http_are_refused() {
        // Cleartext http to a real host must never carry a credential.
        // The refusal happens before connecting.
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Basic {
                username: "alice".to_string(),
                password: "s3cr3t".into(),
            }))),
        )
        .unwrap();
        let err = client.get("http://example.com/").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn userinfo_detection_is_authority_only() {
        assert!(url_has_userinfo("http://user:pass@example.com/"));
        assert!(url_has_userinfo("http://user@example.com"));
        // A malformed single-slash scheme carries its authority
        // after the one slash (area audit on #1255): the WHATWG
        // parser normalises it away, so the guard must see it.
        assert!(url_has_userinfo("http:/user:pass@example.com/path"));
        assert!(url_has_userinfo("http:/user@example.com/path"));
        // A `://` in the query must not stand in for the scheme:
        // the query supplies the delimiter,
        // so the guard looks at the nested host instead of the
        // original userinfo.
        assert!(url_has_userinfo(
            "http:/user:MARKER@example.org/path?next=https://other.example.org"
        ));
        assert!(!url_has_userinfo(
            "http:/path?next=https://other.example.org"
        ));
        assert!(!url_has_userinfo("http:/path/to/file"));
        assert!(!url_has_userinfo("C:/user@host"));
        assert!(!url_has_userinfo("http://example.com/@user"));
        assert!(!url_has_userinfo("http://example.com/?x=user@host"));
        assert!(!url_has_userinfo("http://example.com/"));
        assert!(!url_has_userinfo("example.com"));
    }

    #[test]
    fn userinfo_url_without_credentials_is_still_transport_checked() {
        // A userinfo URL carries a credential in the URL itself, so
        // the transport check applies even with Credentials::None:
        // http://user:pass@example.com/ would otherwise send the
        // password in cleartext.
        assert!(
            require_credentials_transport("http://user:pass@example.com/", &Credentials::None)
                .is_err()
        );
        // Loopback and https userinfo URLs are not a cleartext leak.
        assert!(
            require_credentials_transport("http://user:pass@127.0.0.1/x", &Credentials::None)
                .is_ok()
        );
        assert!(
            require_credentials_transport("https://user:pass@example.com/", &Credentials::None)
                .is_ok()
        );
        // An `@` in the path is not userinfo.
        assert!(
            require_credentials_transport("http://example.com/@user", &Credentials::None).is_ok()
        );
        // And with credentials configured, a plain http URL is still
        // refused (the pre-existing rule).
        assert!(
            require_credentials_transport(
                "http://example.com/",
                &Credentials::Basic {
                    username: "alice".to_string(),
                    password: "s3cr3t".into(),
                }
            )
            .is_err()
        );
    }

    #[test]
    fn redirect_is_not_followed() {
        // Automatic redirects are disabled: a 302 is an error, and
        // the redirect target sees no request at all — no metadata
        // and no Authorization header reach it.
        let target = LoopbackServer::serve("target-body");
        let redirect = LoopbackServer::serve_redirect(&target.url());
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Bearer {
                token: "tok3n".into(),
            }))),
        )
        .unwrap();
        let err = client.get(&redirect.url()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Redirect);
        assert!(err.context.contains("redirect"), "{err:?}");
        // The redirector saw exactly one request (the initial GET);
        // the target saw none (joining its handle waits out the
        // 5s accept deadline, so this test is slow by design).
        let first = redirect.request().expect("redirector recorded the request");
        assert!(
            first.starts_with("GET /test HTTP/1.1\r\n"),
            "redirector saw a different request; request: {}",
            redact_authorization(&first)
        );
        assert_eq!(target.request(), None);
    }

    #[test]
    fn mirror_redirect_is_followed_to_the_target_file() {
        // The mirror download follows a 302: the redirector answers
        // 302 to the target, the target serves the bytes, and they
        // land in the file. This is the test the old `get_bytes`
        // mirror path would have failed — every fetch ended in
        // `redirect_error` before the API fallback — because the
        // redirect target sees the request and the file holds its
        // body. The client is built with a Bearer seam, but the
        // mirror call passes no credentials, so no Authorization
        // header reaches either hop.
        let target = LoopbackServer::serve("mirror-rpm-bytes");
        let redirect = LoopbackServer::serve_redirect(&target.url());
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Bearer {
                token: "tok3n".into(),
            }))),
        )
        .unwrap();
        let path = crate::env::temp_dir()
            .join(format!("geectl-mirror-redirect-{}.rpm", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let written = client
            .get_to_file_mirror(
                &redirect.url(),
                &Credentials::None,
                &path,
                MAX_MIRROR_RPM_BYTES,
            )
            .unwrap();
        assert_eq!(written, "mirror-rpm-bytes".len() as u64);
        assert_eq!(std::fs::read(&path).unwrap(), b"mirror-rpm-bytes");
        let _ = std::fs::remove_file(&path);
        let first = redirect.request().expect("redirector recorded the request");
        assert!(
            first.starts_with("GET /test HTTP/1.1\r\n"),
            "redirector saw a different request; request: {}",
            redact_authorization(&first)
        );
        assert_eq!(target.authorization(), None);
    }

    #[test]
    fn mirror_redirect_carries_credentials_only_to_the_first_hop() {
        // Credentials belong to the mirror, not to wherever it
        // points: the redirector sees the Bearer the call passed,
        // the target sees none.
        let target = LoopbackServer::serve("mirror-rpm-bytes");
        let redirect = LoopbackServer::serve_redirect(&target.url());
        let client = UreqClient::new(Timeout::default()).unwrap();
        let path = crate::env::temp_dir().join(format!(
            "geectl-mirror-redirect-auth-{}.rpm",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let written = client
            .get_to_file_mirror(
                &redirect.url(),
                &Credentials::Bearer {
                    token: "mirror-first-hop".into(),
                },
                &path,
                MAX_MIRROR_RPM_BYTES,
            )
            .unwrap();
        assert_eq!(written, "mirror-rpm-bytes".len() as u64);
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            redirect.authorization().as_deref(),
            Some("Bearer mirror-first-hop")
        );
        assert_eq!(target.authorization(), None);
    }

    #[test]
    fn mirror_download_is_single_shot_on_a_5xx() {
        // A mirror 500 is attempted exactly once: no retries, no
        // backoff — the caller falls back to the API instead of
        // paying three attempts with 1/2/4 s backoff per dep.
        let server = CountingServer::serve_status("boom", 500);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let path =
            crate::env::temp_dir().join(format!("geectl-mirror-5xx-{}.rpm", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let err = client
            .get_to_file_mirror(
                &server.url(),
                &Credentials::None,
                &path,
                MAX_MIRROR_RPM_BYTES,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(!path.exists());
        assert_eq!(server.hits(), 1);
    }

    #[test]
    fn mirror_error_body_is_bounded_for_diagnostics() {
        // The mirror stream is a capped read, so a non-2xx
        // response must not buffer the shared 100 MiB
        // error-body limit for its diagnosis: the diagnosis
        // read is bounded at the diagnostic cap, and a summary
        // past the bound is simply absent — the code-only
        // mapping still applies. The body is valid XML with
        // the summary past the bound, so it is the bound — not
        // a parse failure — that suppresses the summary.
        let mut body = b"<status code=\"not_found\">".to_vec();
        body.extend_from_slice(&vec![b'x'; ERROR_BODY_DIAGNOSTIC_CAP + 1]);
        body.extend_from_slice(b"<summary>mirror gone</summary></status>");
        let response = raw_response(
            "404 Not Found",
            &[("Content-Length", &body.len().to_string())],
            &body,
        );
        let server = LoopbackServer::serve_raw(response);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let path = crate::env::temp_dir().join(format!(
            "geectl-mirror-error-body-{}.rpm",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let err = client
            .get_to_file_mirror(
                &server.url(),
                &Credentials::None,
                &path,
                MAX_MIRROR_RPM_BYTES,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(
            !err.to_string().contains("mirror gone"),
            "a summary past the diagnostic bound must not appear: {err}"
        );
        assert!(!path.exists());
        let _ = server.request();
    }

    #[test]
    fn mirror_download_does_not_refuse_text_charset_response() {
        // The charset guard is scoped to the capped read: the
        // mirror download returns the bytes as ureq yields them
        // instead of refusing. What those bytes are depends on
        // the build — with ureq's `charset` feature off they are
        // the original bytes, with it on they are the transcoded
        // bytes — so the test accepts either form, and fails on
        // anything else (a refusal, a truncation, mojibake).
        let response = raw_response(
            "200 OK",
            &[
                ("Content-Length", "4"),
                ("Content-Type", "text/plain; charset=iso-8859-1"),
            ],
            b"d\xe9j\xe0",
        );
        let server = LoopbackServer::serve_raw(response);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let path = crate::env::temp_dir()
            .join(format!("geectl-mirror-charset-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let downloaded = client
            .get_to_file_mirror(
                &server.url(),
                &Credentials::None,
                &path,
                MAX_MIRROR_RPM_BYTES,
            )
            .unwrap();
        assert!(
            downloaded == 4 || downloaded == 6,
            "the file is written, not refused: {downloaded} bytes"
        );
        let bytes = std::fs::read(&path).unwrap();
        assert!(
            bytes == b"d\xe9j\xe0" || bytes == "déjà".as_bytes(),
            "the file holds the original or the transcoded text: {bytes:?}"
        );
        let _ = std::fs::remove_file(&path);
        let _ = server.request();
    }

    #[test]
    fn mirror_download_refuses_a_body_over_the_cap() {
        // A Content-Length over the cap fails before the file is
        // created: a hostile mirror cannot make geectl write past
        // the cap to disk.
        let data = vec![b'a'; 100];
        let client = UreqClient::new(Timeout::default()).unwrap();
        let (port, server) = serve_bytes_once(data);
        let url = format!("http://127.0.0.1:{port}/pkg.rpm");
        let path = crate::env::temp_dir()
            .join(format!("geectl-mirror-over-cap-{}.rpm", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let err = client
            .get_to_file_mirror(&url, &Credentials::None, &path, 10)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
        assert!(err.context.contains("cap"), "{err:?}");
        assert!(!path.exists());
        server.join().expect("server thread");
        // No declared length to pre-check: a chunked body
        // crossing the cap mid-stream fails the same way, and
        // the partial file never exceeds the limit.
        let response = raw_chunked_response(
            "200 OK",
            &[("Transfer-Encoding", "chunked")],
            &vec![b'a'; 4096],
        );
        let server = LoopbackServer::serve_raw(response);
        let err = client
            .get_to_file_mirror(&server.url(), &Credentials::None, &path, 1024)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
        assert!(
            std::fs::metadata(&path).unwrap().len() <= 1024,
            "the partial file is bounded by the cap"
        );
        let _ = std::fs::remove_file(&path);
        let _ = server.request();
    }

    #[test]
    fn valid_mirror_url_accepts_and_rejects() {
        assert!(valid_mirror_url("https://mirror.example.com/repos/"));
        assert!(valid_mirror_url("HTTPS://mirror.example.com/repos/"));
        assert!(valid_mirror_url("https://example.com:8443/x"));
        assert!(valid_mirror_url(
            "https://download.opensuse.org/tumbleweed/repo/oss/"
        ));
        assert!(!valid_mirror_url("http://mirror.example.com/repos/"));
        assert!(!valid_mirror_url("container://example.com/"));
        assert!(!valid_mirror_url("https://user:pass@mirror.example.com/"));
        assert!(!valid_mirror_url("https://mirror.example.com/?x=1"));
        assert!(!valid_mirror_url("https://mirror.example.com/#frag"));
        assert!(!valid_mirror_url("https://127.0.0.1/x"));
        assert!(!valid_mirror_url("https://localhost/x"));
        assert!(!valid_mirror_url("https://LOCALHOST:8443/x"));
        assert!(!valid_mirror_url("https://10.0.0.1/x"));
        assert!(!valid_mirror_url("https://192.168.1.1/x"));
        assert!(!valid_mirror_url("https://172.16.0.1/x"));
        assert!(!valid_mirror_url("https://169.254.1.1/x"));
        assert!(!valid_mirror_url("https://[::1]/x"));
        assert!(!valid_mirror_url("https://[fe80::1]/x"));
        assert!(!valid_mirror_url("https://[fc00::1]/x"));
        assert!(!valid_mirror_url("https://0.0.0.0/x"));
        assert!(!valid_mirror_url("https://0.0.0.0:8443/x"));
        assert!(!valid_mirror_url("https://[::]/x"));
        assert!(!valid_mirror_url("https://[::ffff:10.0.0.1]/x"));
        assert!(!valid_mirror_url("https://[::ffff:192.168.1.1]/x"));
        assert!(!valid_mirror_url("https://[::ffff:172.16.0.1]/x"));
        assert!(valid_mirror_url("https://[::ffff:8.8.8.8]/x"));
        // Spellings the system resolver maps to loopback although
        // the strict IP parser rejects them.
        assert!(!valid_mirror_url("https://127.1/x"));
        assert!(!valid_mirror_url("https://2130706433/x"));
        assert!(!valid_mirror_url("https://0x7f.0.0.1/x"));
        assert!(!valid_mirror_url("https://127.0.0.1./x"));
        assert!(!valid_mirror_url("https://localhost./x"));
        assert!(!valid_mirror_url("https://mirror.localhost/x"));
        assert!(valid_mirror_url("https://8.8.8.8/x"));
        assert!(valid_mirror_url("https://mirror.example.com./x"));
        assert!(!valid_mirror_url(""));
        assert!(!valid_mirror_url("mirror.example.com/x"));
        assert!(!valid_mirror_url("https:///x"));
    }

    #[test]
    fn mirror_redirect_resolution_keeps_the_scheme() {
        // An absolute target must keep the current scheme, with no
        // userinfo, query, or fragment; a relative target resolves
        // against the current URL.
        assert_eq!(
            resolve_mirror_redirect(
                "https://mirror.example.com/a/b.rpm",
                "https://cdn.example.com/a/b.rpm"
            ),
            Some("https://cdn.example.com/a/b.rpm".to_string())
        );
        assert_eq!(
            resolve_mirror_redirect("https://mirror.example.com/a/b.rpm", "/x.rpm"),
            Some("https://mirror.example.com/x.rpm".to_string())
        );
        assert_eq!(
            resolve_mirror_redirect("https://mirror.example.com/a/b.rpm", "c.rpm"),
            Some("https://mirror.example.com/a/c.rpm".to_string())
        );
        assert_eq!(
            resolve_mirror_redirect("http://127.0.0.1:1/test", "http://127.0.0.1:2/test"),
            Some("http://127.0.0.1:2/test".to_string())
        );
        // An absolute target to a non-public host is refused even
        // when the scheme matches: the starting URL passed the
        // public-host guard, and the redirect must not step off it.
        // The loopback case above stays allowed only because the
        // target is the host the chain is already on.
        assert_eq!(
            resolve_mirror_redirect(
                "https://mirror.example.com/a/b.rpm",
                "https://127.0.0.1/a/b.rpm"
            ),
            None
        );
        assert_eq!(
            resolve_mirror_redirect(
                "https://mirror.example.com/a/b.rpm",
                "https://10.0.0.1/a/b.rpm"
            ),
            None
        );
        assert_eq!(
            resolve_mirror_redirect(
                "https://mirror.example.com/a/b.rpm",
                "https://192.168.1.1/a/b.rpm"
            ),
            None
        );
        assert_eq!(
            resolve_mirror_redirect(
                "https://mirror.example.com/a/b.rpm",
                "https://169.254.1.1/a/b.rpm"
            ),
            None
        );
        assert_eq!(
            resolve_mirror_redirect(
                "https://mirror.example.com/a/b.rpm",
                "https://[::1]/a/b.rpm"
            ),
            None
        );
        assert_eq!(
            resolve_mirror_redirect(
                "https://mirror.example.com/a/b.rpm",
                "https://[fc00::1]/a/b.rpm"
            ),
            None
        );
        assert_eq!(
            resolve_mirror_redirect(
                "https://mirror.example.com/a/b.rpm",
                "https://localhost/a/b.rpm"
            ),
            None
        );
        assert_eq!(
            resolve_mirror_redirect(
                "https://mirror.example.com/a/b.rpm",
                "http://cdn.example.com/a/b.rpm"
            ),
            None
        );
        assert_eq!(
            resolve_mirror_redirect(
                "https://mirror.example.com/a/b.rpm",
                "https://127.1/a/b.rpm"
            ),
            None
        );
        assert_eq!(
            resolve_mirror_redirect("http://127.0.0.1:1/test", "https://127.0.0.1:2/test"),
            None
        );
        assert_eq!(
            resolve_mirror_redirect(
                "https://mirror.example.com/a/b.rpm",
                "https://user:pass@cdn.example.com/a/b.rpm"
            ),
            None
        );
        assert_eq!(
            resolve_mirror_redirect(
                "https://mirror.example.com/a/b.rpm",
                "https://cdn.example.com/a/b.rpm?x=1"
            ),
            None
        );
        assert_eq!(
            resolve_mirror_redirect(
                "https://mirror.example.com/a/b.rpm",
                "https://cdn.example.com/a/b.rpm#frag"
            ),
            None
        );
        assert_eq!(
            resolve_mirror_redirect(
                "https://mirror.example.com/a/b.rpm",
                "//cdn.example.com/a/b.rpm"
            ),
            None
        );
        assert_eq!(
            resolve_mirror_redirect("https://mirror.example.com/a/b.rpm", ""),
            None
        );
    }

    #[test]
    fn loopback_detection_is_authority_only() {
        assert!(is_loopback_url("http://127.0.0.1:8080/x"));
        assert!(is_loopback_url("http://localhost/x"));
        assert!(is_loopback_url("http://LOCALHOST:8080/x"));
        assert!(is_loopback_url("http://[::1]:8080/x"));
        assert!(is_loopback_url("http://user:pass@127.0.0.1/x"));
        // An encoded separator is not a delimiter: `%40` is
        // data inside the host name, so the transport host of
        // `user%40127.0.0.1` is not loopback, and neither is
        // `user:pass%40127.0.0.1:8080`.
        // A literal `@` still separates userinfo from the host:
        // `user%40evil@127.0.0.1` is a userinfo plus a loopback
        // host.
        assert!(!is_loopback_url("http://user%40127.0.0.1/x"));
        assert!(!is_loopback_url("http://user:pass%40127.0.0.1:8080/x"));
        assert!(!is_loopback_url("http://user%2540127.0.0.1/x"));
        assert!(is_loopback_url("http://user%40evil@127.0.0.1/x"));
        assert!(!is_loopback_url("http://127.0.0.1%40evil.com/"));
        assert!(!is_loopback_url("http://example.com/"));
        // A DNS name that merely starts with "127." is not loopback.
        assert!(!is_loopback_url("http://127.0.0.1.evil.com/"));
        // A bracketed host counts only when the closing bracket is
        // followed by end of authority or a `:port`: `http://[::1]evil.com`
        // is not loopback, while genuine `[::1]` with or without a port is.
        assert!(!is_loopback_url("http://[::1]evil.com"));
        assert!(!is_loopback_url("http://[::1]evil.com:3000"));
        assert!(!is_loopback_url("http://[::1"));
        assert!(is_loopback_url("http://[::1]:8080/x"));
        assert!(is_loopback_url("http://[::1]/x"));
        // A loopback string in the path or query does not count.
        assert!(!is_loopback_url("http://example.com/127.0.0.1"));
        assert!(!is_loopback_url("http://example.com/?x=127.0.0.1"));
        // A `://` in the query must not stand in for the scheme:
        // a query-supplied loopback host is not the transport
        // host, so a cleartext fetch to a remote host must not
        // pass as loopback.
        assert!(!is_loopback_url(
            "http:/evil.example/path?next=http://127.0.0.1/x"
        ));
        assert!(!is_loopback_url(
            "http:/evil.example/path?next=http://localhost/x"
        ));
        // A bracketed host needs its closing bracket followed by the
        // end of the authority or a port: `[::1]evil.com` is a
        // different host, not loopback; an unterminated bracket is
        // not a host at all.
        assert!(!is_loopback_url("http://[::1]evil.com/"));
        assert!(!is_loopback_url("http://[::1/x"));
        // No scheme names no host.
        assert!(!is_loopback_url("127.0.0.1/x"));
        // A `://` in the query or fragment is not the scheme
        // delimiter: the leading scheme owns the dispatch, so a
        // loopback string after a query-supplied `://` never
        // counts — and an scp-like remote to a loopback host never
        // reaches the HTTP transport guard.
        assert!(!is_loopback_url("https:example.org/127.0.0.1?x=://abc"));
        assert!(!is_loopback_url(
            "http://example.com/?next=http://127.0.0.1/x"
        ));
        assert!(!is_loopback_url("127.0.0.1:owner/repo"));
        assert!(!is_loopback_url("localhost:owner/repo"));
    }

    // --- POST tests (OBS submit-request filing) ---

    /// A one-shot loopback server that records the request it receives:
    /// method, Content-Type and Authorization headers, and the body.
    /// Answers 200 with `response`. Loopback only, fixture
    /// credentials only, never a real endpoint and never a real
    /// credential.
    ///
    /// The captured request: (method, Content-Type, Authorization, body).
    type CapturedRequest = (String, Option<String>, Option<String>, String);

    struct RequestCapture {
        port: u16,
        handle: std::thread::JoinHandle<Option<CapturedRequest>>,
    }

    impl RequestCapture {
        fn serve(response: &'static str) -> Self {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
            listener.set_nonblocking(true).expect("nonblocking");
            let port = listener.local_addr().expect("local addr").port();
            let handle = crate::env::spawn_thread(move || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break Some(stream),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if std::time::Instant::now() > deadline {
                                break None;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        Err(_) => break None,
                    }
                }?;
                use std::io::{Read, Write};
                // On macOS/BSD, the accepted stream inherits the
                // listener's non-blocking mode: without this
                // the read below returns WouldBlock at once
                // (and the read timeout is a no-op), so the
                // server answers a request it never read.
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            // The body follows the header terminator;
                            // stop once the declared Content-Length
                            // bytes have arrived.
                            if let Some(headers_end) = find_subsequence(&buf, b"\r\n\r\n") {
                                let headers =
                                    String::from_utf8_lossy(&buf[..headers_end]).to_string();
                                let content_length = headers
                                    .lines()
                                    .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                                    .and_then(|l| {
                                        l["content-length:".len()..].trim().parse::<usize>().ok()
                                    })
                                    .unwrap_or(0);
                                if buf.len() >= headers_end + 4 + content_length {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                let (head, body) = match text.split_once("\r\n\r\n") {
                    Some((head, body)) => (head.to_string(), body.to_string()),
                    None => (text.clone(), String::new()),
                };
                let method = head
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let header = |name: &str| {
                    head.lines()
                        .find(|l| {
                            l.to_ascii_lowercase()
                                .starts_with(&name.to_ascii_lowercase())
                        })
                        .map(|l| l[name.len() + 1..].trim().to_string())
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{}",
                    response.len(),
                    response
                );
                let _ = stream.write_all(response.as_bytes());
                Some((
                    method,
                    header("Content-Type:"),
                    header("Authorization:"),
                    body,
                ))
            });
            RequestCapture { port, handle }
        }

        fn url(&self) -> String {
            format!("http://127.0.0.1:{}/request?cmd=create", self.port)
        }

        fn url_for(&self, path: &str) -> String {
            format!("http://127.0.0.1:{}{}", self.port, path)
        }

        fn captured(self) -> CapturedRequest {
            self.handle
                .join()
                .expect("server thread")
                .expect("a request arrived")
        }
    }

    fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    #[test]
    fn post_sends_body_content_type_and_auth() {
        let server = RequestCapture::serve("created");
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Basic {
                username: "alice".to_string(),
                password: "s3cr3t".into(),
            }))),
        )
        .unwrap();
        let body = "<request><action type=\"submit\"/></request>";
        assert_eq!(
            client
                .post(
                    &server.url(),
                    body,
                    &Credentials::Basic {
                        username: "alice".to_string(),
                        password: "s3cr3t".into(),
                    }
                )
                .unwrap(),
            "created"
        );
        let (method, content_type, auth, received_body) = server.captured();
        assert_eq!(method, "POST");
        assert_eq!(content_type.as_deref(), Some("application/xml"));
        use base64::Engine;
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("alice:s3cr3t")
        );
        assert_eq!(auth.as_deref(), Some(expected.as_str()));
        assert_eq!(received_body, body);
    }

    /// A loopback server that answers one request with `body` as raw
    /// bytes, then exits. Returns the port and the server thread. The
    /// accept loop is nonblocking with a 5s deadline, so a test that
    /// never connects does not hang the suite.
    fn serve_bytes_once(body: Vec<u8>) -> (u16, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("local addr").port();
        let handle = crate::env::spawn_thread(move || {
            use std::io::Write;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // On macOS/BSD, the accepted stream inherits the
                        // listener's non-blocking mode: without this
                        // the read below returns WouldBlock at once
                        // (and the read timeout is a no-op), so the
                        // server answers a request it never read.
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let _ = read_request(&mut stream);
                        let mut response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        response.extend_from_slice(&body);
                        let _ = stream.write_all(&response);
                        let _ = stream.flush();
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                        return;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() > deadline {
                            return;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            }
        });
        (port, handle)
    }

    #[test]
    fn get_bytes_does_not_refuse_text_charset_response() {
        // The charset guard is scoped to the capped read: the
        // byte read returns the bytes as ureq yields them instead
        // of refusing. What those bytes are depends on the build
        // — with ureq's `charset` feature off they are the
        // original bytes, with it on they are the transcoded
        // bytes — so the test accepts either form, and fails on
        // anything else. Either way the callers that self-decode
        // legacy text keep working.
        let response = raw_response(
            "200 OK",
            &[
                ("Content-Length", "4"),
                ("Content-Type", "text/plain; charset=iso-8859-1"),
            ],
            b"d\xe9j\xe0",
        );
        let server = LoopbackServer::serve_raw(response);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let got = client.get_bytes(&server.url(), &Credentials::None).unwrap();
        assert!(
            got == b"d\xe9j\xe0" || got == "déjà".as_bytes(),
            "the bytes are the original or the transcoded text: {got:?}"
        );
        let _ = server.request();
    }

    #[test]
    fn get_bytes_returns_quoted_charset_bytes_or_transcoded_text() {
        // A quoted charset label is the unquoted label to ureq:
        // with its charset feature enabled the raw-byte path
        // returns transcoded UTF-8, without it the original
        // bytes.
        let body = b"d\xe9j\xe0";
        let response = raw_response(
            "200 OK",
            &[
                ("Content-Length", "4"),
                ("Content-Type", "text/plain; charset=\"windows-1252\""),
            ],
            body,
        );
        let server = LoopbackServer::serve_raw(response);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let got = client.get_bytes(&server.url(), &Credentials::None).unwrap();
        assert!(
            got == body || got == "déjà".as_bytes(),
            "the bytes are the original or the transcoded text: {got:?}"
        );
        let _ = server.request();
    }

    #[test]
    fn get_bytes_returns_raw_bytes_that_get_with_refuses() {
        // RPM magic plus non-UTF-8 bytes: a binary body.
        let bytes: Vec<u8> = vec![0xED, 0xAB, 0xEE, 0xDB, 0x03, 0x00, 0x00, 0x00, 0xFF, 0xFE];
        let client = UreqClient::new(Timeout::default()).unwrap();
        let (port, server) = serve_bytes_once(bytes.clone());
        let url = format!("http://127.0.0.1:{port}/pkg.rpm");
        let got = client.get_bytes(&url, &Credentials::None).unwrap();
        assert_eq!(got, bytes);
        server.join().expect("server thread");
        // The same bytes through get_with are a server error, not a
        // mojibake string: a text read must not silently corrupt a
        // binary body.
        let (port, server) = serve_bytes_once(bytes.clone());
        let url = format!("http://127.0.0.1:{port}/pkg.rpm");
        let err = client.get_with(&url, &Credentials::None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        server.join().expect("server thread");
    }

    /// A loopback server that answers 200 with `body` once and
    /// captures the request head (method line + headers) it received.
    /// Returns the port, the server thread, and the captured head.
    /// A loopback server that takes a request and closes without
    /// answering: the client sent the request and loses the
    /// response mid-transfer, so the PUT fails with an io error
    /// (unexpected EOF while awaiting the response). Closes up to
    /// `max_closes` connections, then exits; the accept loop is
    /// bounded (15s) so a test that never connects fails instead
    /// of hanging the suite.
    fn serve_close_without_response(max_closes: usize) -> (u16, std::thread::JoinHandle<usize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("local addr").port();
        let handle = crate::env::spawn_thread(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
            let mut closes = 0;
            loop {
                if closes >= max_closes {
                    return closes;
                }
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        let _ = read_request(&mut stream);
                        drop(stream);
                        closes += 1;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() > deadline {
                            return closes;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => return closes,
                }
            }
        });
        (port, handle)
    }

    #[test]
    fn put_lost_response_carries_server_error() {
        // The server takes the PUT and closes without answering:
        // the request may have applied, so the failure is a server
        // error (the signal kind), not a network error — a
        // pre-send failure would be one, but this one left the
        // machine. Every attempt hits the closing server.
        let client = UreqClient::new(Timeout::default()).unwrap();
        let (port, server) = serve_close_without_response(RETRY_POLICY.max_retries as usize + 1);
        let url = format!("http://127.0.0.1:{port}/test");
        let err = client
            .put(&url, "<package/>", &Credentials::None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(
            server.join().expect("server thread"),
            RETRY_POLICY.max_retries as usize + 1
        );
    }

    fn serve_bytes_once_capture_request(
        body: Vec<u8>,
    ) -> (
        u16,
        std::thread::JoinHandle<()>,
        std::sync::Arc<std::sync::Mutex<Option<String>>>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("local addr").port();
        let captured: std::sync::Arc<std::sync::Mutex<Option<String>>> =
            std::sync::Arc::new(std::sync::Mutex::new(None));
        let captured_clone = std::sync::Arc::clone(&captured);
        let handle = crate::env::spawn_thread(move || {
            use std::io::Write;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // On macOS/BSD, the accepted stream inherits the
                        // listener's non-blocking mode: without this
                        // the read below returns WouldBlock at once
                        // (and the read timeout is a no-op), so the
                        // server answers a request it never read.
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        // Read until the full request head has
                        // arrived: one read can return a partial head,
                        // or nothing at all.
                        // read_request loops until the header/body
                        // boundary, plus any Content-Length body; a
                        // GET has no body, so this is exactly the head.
                        let buf = read_request(&mut stream).into_bytes();
                        let head = String::from_utf8_lossy(&buf).into_owned();
                        *captured_clone.lock().expect("capture lock") = Some(head);
                        let mut response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        response.extend_from_slice(&body);
                        let _ = stream.write_all(&response);
                        return;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() > deadline {
                            return;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            }
        });
        (port, handle, captured)
    }

    #[test]
    fn get_bytes_sends_no_accept_xml_header() {
        // A binary download must not ask for XML: the bytes are a
        // file, not a document. The text path still asks for it.
        let bytes: Vec<u8> = vec![0xED, 0xAB, 0xEE, 0xDB];
        let client = UreqClient::new(Timeout::default()).unwrap();
        let (port, server, request) = serve_bytes_once_capture_request(bytes.clone());
        let url = format!("http://127.0.0.1:{port}/pkg.rpm");
        let got = client.get_bytes(&url, &Credentials::None).unwrap();
        assert_eq!(got, bytes);
        server.join().expect("server thread");
        let head = request
            .lock()
            .expect("request lock")
            .clone()
            .expect("request seen");
        assert!(
            !head.contains("accept: application/xml"),
            "binary download asked for XML: {head}"
        );
        let (port, server, request) = serve_bytes_once_capture_request(b"<collection/>".to_vec());
        let url = format!("http://127.0.0.1:{port}/collection");
        let _ = client.get_with(&url, &Credentials::None).unwrap();
        server.join().expect("server thread");
        let head = request
            .lock()
            .expect("request lock")
            .clone()
            .expect("request seen");
        assert!(
            head.contains("accept: application/xml"),
            "text read did not ask for XML: {head}"
        );
    }

    /// A loopback server that counts requests and answers 500 to each.
    /// It stays up 1.5s past the last request (longer than the 1s
    /// first-retry backoff), so a retry would be observed as a second
    /// request. Returns the port, the count, and the server thread.
    fn serve_counting_500() -> (
        u16,
        std::sync::Arc<std::sync::atomic::AtomicU32>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("local addr").port();
        let count = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let count_clone = count.clone();
        let handle = crate::env::spawn_thread(move || {
            use std::io::Write;
            let mut last_request: Option<std::time::Instant> = None;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        last_request = Some(std::time::Instant::now());
                        // On macOS/BSD, the accepted stream inherits the
                        // listener's non-blocking mode: without this
                        // the read below returns WouldBlock at once
                        // (and the read timeout is a no-op), so the
                        // server answers a request it never read.
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        // Read the whole request (headers + body):
                        // a single read can return only the headers
                        // when the body arrives in a later segment,
                        // and answering before the body is read resets
                        // the client's body write, which the client
                        // reads as a transport failure and retries.
                        let _ = read_request(&mut stream);
                        let _ = stream.write_all(
                            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if let Some(last) = last_request
                            && last.elapsed() > std::time::Duration::from_millis(1500)
                        {
                            break;
                        }
                        if std::time::Instant::now() > deadline {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        (port, count, handle)
    }

    /// Answer 500 to the first request, then 200: the server a
    /// retrying client must recover from. Like `serve_counting_500`
    /// but with a success after the failure, so a test can assert the
    /// client retried (it got the 200 body) instead of counting
    /// attempts against a server that never succeeds.
    fn serve_500_then_ok() -> (
        u16,
        std::sync::Arc<std::sync::atomic::AtomicU32>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("local addr").port();
        let count = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let count_clone = count.clone();
        let handle = crate::env::spawn_thread(move || {
            use std::io::Write;
            let mut last_request: Option<std::time::Instant> = None;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let n = count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        last_request = Some(std::time::Instant::now());
                        // On macOS/BSD, the accepted stream inherits the
                        // listener's non-blocking mode: without this
                        // the read below returns WouldBlock at once
                        // (and the read timeout is a no-op), so the
                        // server answers a request it never read.
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        // Read the whole request (headers + body):
                        // a single read can return only the headers
                        // when the body arrives in a later segment,
                        // and answering before the body is read resets
                        // the client's body write, which the client
                        // reads as a transport failure and retries.
                        let _ = read_request(&mut stream);
                        // First request fails; the retry succeeds.
                        let response = if n == 0 {
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        } else {
                            let body = "<status code=\"ok\" />";
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        };
                        let _ = stream.write_all(response.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if let Some(last) = last_request {
                            // 3s, not the 1.5s `serve_counting_500`
                            // uses: the client sleeps 1s before its
                            // retry, and the server timestamps the
                            // request before the client reads the 500,
                            // so 1.5s leaves only ~0.5s of margin.
                            if last.elapsed() > std::time::Duration::from_millis(3000) {
                                break;
                            }
                        }
                        if std::time::Instant::now() > deadline {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        (port, count, handle)
    }

    /// Answer 500 to the first request, then 429 to every retry: the
    /// server a retrying PUT meets when the first attempt may have
    /// applied and the server then throttles. Like
    /// `serve_500_then_ok`, but the idle break is 10s, not 3s: the
    /// backoffs between the four attempts are 1s, 2s, 4s, and the
    /// server must survive the 4s gap before the last attempt.
    fn serve_500_then_429() -> (
        u16,
        std::sync::Arc<std::sync::atomic::AtomicU32>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("local addr").port();
        let count = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let count_clone = count.clone();
        let handle = crate::env::spawn_thread(move || {
            use std::io::Write;
            let mut last_request: Option<std::time::Instant> = None;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let n = count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        last_request = Some(std::time::Instant::now());
                        // On macOS/BSD, the accepted stream inherits the
                        // listener's non-blocking mode: without this
                        // the read below returns WouldBlock at once
                        // (and the read timeout is a no-op), so the
                        // server answers a request it never read.
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        // Read the whole request (headers + body):
                        // a single read can return only the headers
                        // when the body arrives in a later segment,
                        // and answering before the body is read resets
                        // the client's body write, which the client
                        // reads as a transport failure and retries.
                        let _ = read_request(&mut stream);
                        // First request fails ambiguously; the
                        // retries are throttled.
                        let response = if n == 0 {
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        } else {
                            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        };
                        let _ = stream.write_all(response.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if let Some(last) = last_request {
                            // 10s: the backoffs between the four
                            // attempts are 1s, 2s, 4s, so the server
                            // must survive the 4s gap before the
                            // last attempt.
                            if last.elapsed() > std::time::Duration::from_millis(10000) {
                                break;
                            }
                        }
                        if std::time::Instant::now() > deadline {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        (port, count, handle)
    }

    /// Answer 500 to the first request, then 409 to every retry: the
    /// server a retrying PUT meets when the first attempt may have
    /// applied and the resource then reports a conflict. Like
    /// `serve_500_then_ok`, but the idle break is 10s, not 3s: the
    /// backoffs between the four attempts are 1s, 2s, 4s, and the
    /// server must survive the 4s gap before the last attempt.
    fn serve_500_then_409() -> (
        u16,
        std::sync::Arc<std::sync::atomic::AtomicU32>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("local addr").port();
        let count = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let count_clone = count.clone();
        let handle = crate::env::spawn_thread(move || {
            use std::io::Write;
            let mut last_request: Option<std::time::Instant> = None;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let n = count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        last_request = Some(std::time::Instant::now());
                        // On macOS/BSD, the accepted stream inherits the
                        // listener's non-blocking mode: without this
                        // the read below returns WouldBlock at once
                        // (and the read timeout is a no-op), so the
                        // server answers a request it never read.
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                        // Read the whole request (headers + body):
                        // a single read can return only the headers
                        // when the body arrives in a later segment,
                        // and answering before the body is read resets
                        // the client's body write, which the client
                        // reads as a transport failure and retries.
                        let _ = read_request(&mut stream);
                        // First request fails ambiguously; the
                        // retries report a conflict.
                        let response = if n == 0 {
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        } else {
                            "HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                        };
                        let _ = stream.write_all(response.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if let Some(last) = last_request {
                            // 10s: the backoffs between the four
                            // attempts are 1s, 2s, 4s, so the server
                            // must survive the 4s gap before the
                            // last attempt.
                            if last.elapsed() > std::time::Duration::from_millis(10000) {
                                break;
                            }
                        }
                        if std::time::Instant::now() > deadline {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        (port, count, handle)
    }

    /// How a download server fails a `get_to_file` download.
    /// `Sever` closes the socket mid-body; `Stall` holds it open
    /// past the client's read timeout, then closes it. `Once` fails
    /// only the first attempt, `Always` every attempt.
    #[derive(Clone, Copy)]
    enum DownloadBehavior {
        SeverOnce,
        StallOnce,
        SeverAlways,
        StallAlways,
        AlwaysOk,
    }

    /// The shared accept loop for the loopback servers that answer
    /// each connection on its own thread (`serve_download`,
    /// `serve_attempt_responses`): binds, counts connections, and
    /// stops on the shutdown flag (when given), the 8 s idle
    /// backstop, or the 30 s deadline. `on_connection` runs on the
    /// connection's own thread with its connection index, so a
    /// stalled connection never blocks the retry behind it. A real
    /// server answers connections concurrently; the test server
    /// does the same.
    fn serve_loopback(
        shutdown: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
        on_connection: impl Fn(std::net::TcpStream, u32) + Send + Sync + 'static,
    ) -> (
        u16,
        std::sync::Arc<std::sync::atomic::AtomicU32>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("local addr").port();
        let count = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let count_clone = count.clone();
        let on_connection = std::sync::Arc::new(on_connection);
        let handle = crate::env::spawn_thread(move || {
            let mut last_request: Option<std::time::Instant> = None;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let n = count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        last_request = Some(std::time::Instant::now());
                        // One thread per connection: a stalled
                        // connection holds its thread for the whole
                        // stall sleep, and the retry must not wait
                        // behind it.
                        let on_connection = std::sync::Arc::clone(&on_connection);
                        crate::env::spawn_thread(move || {
                            // On macOS/BSD, the accepted stream inherits the
                            // listener's non-blocking mode: without this
                            // the read below returns WouldBlock at once
                            // (and the read timeout is a no-op), so the
                            // server answers a request it never read.
                            let _ = stream.set_nonblocking(false);
                            on_connection(stream, n);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if let Some(shutdown) = &shutdown
                            && shutdown.load(std::sync::atomic::Ordering::SeqCst)
                        {
                            break;
                        }
                        if let Some(last) = last_request {
                            // Past the longest backoff gap (4 s) with
                            // margin: the client may still be
                            // sleeping before its last attempt.
                            if last.elapsed() > std::time::Duration::from_secs(8) {
                                break;
                            }
                        }
                        if std::time::Instant::now() > deadline {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        (port, count, handle)
    }

    /// A loopback server that answers `get_to_file` downloads with
    /// `body`, failing attempts per `behavior`. Returns the port,
    /// the request count, and the server thread. The server stays
    /// up past the longest backoff gap (4 s) so a retrying client
    /// still finds it on its last attempt. Each connection runs on
    /// its own thread, so a stalled connection never blocks the
    /// retry behind it.
    fn serve_download(
        body: Vec<u8>,
        behavior: DownloadBehavior,
    ) -> (
        u16,
        std::sync::Arc<std::sync::atomic::AtomicU32>,
        std::thread::JoinHandle<()>,
    ) {
        serve_loopback(None, move |mut stream, n| {
            use std::io::Write;
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let _ = read_request(&mut stream);
            let fail = match behavior {
                DownloadBehavior::SeverOnce | DownloadBehavior::StallOnce => n == 0,
                DownloadBehavior::SeverAlways | DownloadBehavior::StallAlways => true,
                DownloadBehavior::AlwaysOk => false,
            };
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(headers.as_bytes());
            if fail {
                let half = body.len() / 2;
                let _ = stream.write_all(&body[..half]);
                if matches!(
                    behavior,
                    DownloadBehavior::StallOnce | DownloadBehavior::StallAlways
                ) {
                    // Hold the socket open past the
                    // client's read timeout (1 s in the
                    // stall tests) before closing it.
                    std::thread::sleep(std::time::Duration::from_secs(3));
                }
            } else {
                let _ = stream.write_all(&body);
            }
        })
    }

    /// A loopback server that answers each connection with the
    /// next response in `responses`, in order, and counts the
    /// connections: for retry-path tests, where the first attempt
    /// must fail one way and the next attempt succeed another.
    /// After reading a complete GET request, the server calls
    /// `probe` with the connection index, before writing the
    /// response head — a test that needs to observe shared client
    /// state at that moment passes a probe that captures it there,
    /// synchronised with the server instead of polling for it. A
    /// read that stops early (timeout, EOF, read error) is not a
    /// request: the server neither probes nor answers it, so the
    /// probe never records a state for a request that never
    /// arrived. The server
    /// stops once the caller sets the returned shutdown flag —
    /// signal it when the client call returns, instead of joining
    /// out the idle timer. The server stays up past the longest
    /// backoff gap (4 s) so a retrying client still finds it on
    /// its last attempt, and the idle timer and deadline stay as
    /// backstops for a caller that never signals.
    fn serve_attempt_responses(
        responses: Vec<Vec<u8>>,
        probe: Option<std::sync::Arc<dyn Fn(usize) + Send + Sync>>,
    ) -> (
        u16,
        std::sync::Arc<std::sync::atomic::AtomicU32>,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<()>,
    ) {
        let shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let shutdown_clone = shutdown.clone();
        let (port, count, handle) = serve_loopback(Some(shutdown_clone), move |mut stream, n| {
            use std::io::Write;
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let response = responses
                .get(n as usize)
                .cloned()
                .unwrap_or_else(|| responses.last().cloned().unwrap_or_default());
            // Only a complete GET is a request: a
            // read that stopped early (timeout, EOF,
            // read error) is neither probed nor
            // answered — the probe would record a
            // slot state for a request that never
            // arrived, and the client is already
            // failing without its response.
            if !read_request(&mut stream).is_complete_get() {
                return;
            }
            if let Some(probe) = &probe {
                probe(n as usize);
            }
            let _ = stream.write_all(&response);
        });
        (port, count, shutdown, handle)
    }

    #[test]
    fn post_is_never_retried() {
        // A 500 must come back as a ServerError after exactly ONE
        // attempt: a retried POST could file a duplicate submit
        // request.
        let (port, count, handle) = serve_counting_500();
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/request?cmd=create");
        let err = client
            .post(&url, "<request/>", &Credentials::None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        handle.join().expect("server thread");
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn put_sends_xml_body() {
        let server = LoopbackServer::serve("<status code=\"ok\" />");
        let client = UreqClient::new(Timeout::default()).unwrap();
        let body =
            "<project name=\"home:alice\"><title>t</title><description>d</description></project>";
        assert_eq!(
            client.put(&server.url(), body, &Credentials::None).unwrap(),
            "<status code=\"ok\" />"
        );
        let request = server.request().expect("server recorded the request");
        // Method, content type, and body — exactly what a `_meta` PUT needs.
        assert!(
            request.starts_with("PUT /test HTTP/1.1\r\n"),
            "PUT method line wrong; request: {request}"
        );
        assert!(
            request
                .lines()
                .any(|l| l.eq_ignore_ascii_case("content-type: application/xml")),
            "PUT must carry Content-Type: application/xml; request: {request}"
        );
        let sent_body = request
            .split("\r\n\r\n")
            .nth(1)
            .expect("request has a body");
        assert_eq!(sent_body, body);
    }

    #[test]
    fn put_json_with_sends_json_body() {
        let server = LoopbackServer::serve("");
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Bearer {
                token: "seam-token".into(),
            }))),
        )
        .unwrap();
        let body = "{\"permission\":\"write\"}";
        let explicit = Credentials::Bearer {
            token: "explicit-token".into(),
        };
        assert_eq!(
            client
                .put_json_with(&server.url(), body, &explicit)
                .unwrap(),
            ""
        );
        let request = server.request().expect("server recorded the request");
        // Method, content type, body, and auth — exactly what a
        // Gitea collaborator PUT needs: the explicit Bearer, not
        // the seam one.
        assert!(
            request.starts_with("PUT /test HTTP/1.1\r\n"),
            "PUT method line wrong; request: {}",
            redact_authorization(&request)
        );
        assert!(
            request
                .lines()
                .any(|l| l.eq_ignore_ascii_case("content-type: application/json")),
            "PUT must carry Content-Type: application/json; request: {}",
            redact_authorization(&request)
        );
        let (_, sent_body) = request.split_once("\r\n\r\n").expect("request has a body");
        assert_eq!(sent_body, body);
        assert!(
            request
                .lines()
                .any(|l| l.eq_ignore_ascii_case("authorization: Bearer explicit-token")),
            "PUT must carry the explicit Bearer, not the seam one; request: {}",
            redact_authorization(&request)
        );
        assert!(
            !request.contains("seam-token"),
            "the seam token must not reach the wire; request: {}",
            redact_authorization(&request)
        );
    }

    #[test]
    fn put_file_sends_octet_stream_body() {
        let server = LoopbackServer::serve("<status code=\"ok\" />");
        let client = UreqClient::new(Timeout::default()).unwrap();
        let body = "Name: foo\nVersion: 1.0\n";
        assert_eq!(
            client
                .put_file(&server.url(), body, &Credentials::None)
                .unwrap(),
            "<status code=\"ok\" />"
        );
        let request = server.request().expect("server recorded the request");
        // Method, content type, and body — exactly what a file PUT needs.
        assert!(
            request.starts_with("PUT /test HTTP/1.1\r\n"),
            "PUT method line wrong; request: {request}"
        );
        assert!(
            request
                .lines()
                .any(|l| l.eq_ignore_ascii_case("content-type: application/octet-stream")),
            "PUT file must carry Content-Type: application/octet-stream; request: {request}"
        );
        let sent_body = request
            .split("\r\n\r\n")
            .nth(1)
            .expect("request has a body");
        assert_eq!(sent_body, body);
    }

    #[test]
    fn put_retries_after_500() {
        // A 500 on the first attempt must be retried, and the retry
        // must return the 200 body: PUT is idempotent (re-PUTting the
        // same `_meta` returns the same 200), so unlike POST a retry
        // cannot duplicate anything. The counting 500 server cannot
        // serve this: its idle break (1.5s) is shorter than the
        // backoff between the second and third attempts, so it exits
        // mid-retry — hence the 500-then-200 server below.
        let (port, count, handle) = serve_500_then_ok();
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/source/home:alice/_meta");
        assert_eq!(
            client.put(&url, "<project/>", &Credentials::None).unwrap(),
            "<status code=\"ok\" />"
        );
        handle.join().expect("server thread");
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn put_500_then_429_returns_rate_limited_with_mutation_signal() {
        // A 500 on the first PUT may have applied while its
        // response was lost; the retries then hit 429s, so the
        // final error is RateLimited — but the earlier ambiguous
        // failure must survive on it, or the pool-create recovery
        // drops the package that may exist.
        let (port, count, handle) = serve_500_then_429();
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/source/home:alice/_meta");
        let err = client
            .put(&url, "<project/>", &Credentials::None)
            .expect_err("a 500 then 429s must fail");
        assert_eq!(err.kind(), ErrorKind::RateLimited);
        assert!(
            err.may_have_applied(),
            "the earlier 500 must survive on the final 429: {err}"
        );
        handle.join().expect("server thread");
        // The 429 carries no `Retry-After`, so it returns at
        // once: the 500 attempt plus one throttled attempt.
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn put_500_then_409_returns_conflict_with_mutation_signal() {
        // A 500 on the first PUT may have applied; the retry then
        // gets a 409 — a definitive refusal, not a retry — so the
        // final error is AlreadyExists, and it must still carry
        // the earlier ambiguity: the package may exist.
        let (port, count, handle) = serve_500_then_409();
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/source/home:alice/_meta");
        let err = client
            .put(&url, "<project/>", &Credentials::None)
            .expect_err("a 500 then a 409 must fail");
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(
            err.may_have_applied(),
            "the earlier 500 must survive on the final 409: {err}"
        );
        handle.join().expect("server thread");
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn put_200_with_invalid_utf8_body_carries_mutation_signal() {
        // The 2xx already arrived when the body read fails: for a
        // PUT the server applied the mutation and only the
        // confirmation body was lost, so the failure carries the
        // may-have-applied signal even with no earlier attempt.
        // serve_raw exists for bodies that are not valid UTF-8.
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n\xff\xfe\xfd"
            .to_vec();
        let server = LoopbackServer::serve_raw(response);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let err = client
            .put(&server.url(), "<project/>", &Credentials::None)
            .expect_err("an invalid-UTF-8 body must fail");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.may_have_applied(),
            "a 2xx with an unreadable body means the PUT applied: {err}"
        );
        let request = server.request().expect("the server records the request");
        assert!(
            request.starts_with("PUT "),
            "the recorded request is a PUT: {request}"
        );
    }

    #[test]
    fn put_persistent_429_returns_rate_limited_without_mutation_signal() {
        // A 429 on every attempt is a definitive refusal: the
        // server answered each time, so nothing applied and the
        // final error carries no may-have-applied signal.
        let server = CountingServer::serve_status("", 429);
        let client = UreqClient::new(Timeout::default()).unwrap();
        let err = client
            .put(&server.url(), "<project/>", &Credentials::None)
            .expect_err("persistent 429s must fail");
        assert_eq!(err.kind(), ErrorKind::RateLimited);
        assert!(
            !err.may_have_applied(),
            "a pure 429 refusal carries no signal: {err}"
        );
        // No `Retry-After`: a throttling server is not retried
        // on blind backoff, so exactly one attempt.
        assert_eq!(server.hits(), 1);
    }

    #[test]
    fn retry_delay_gates_429_on_retry_after() {
        // No usable wait named: a 429 never retries.
        assert_eq!(retry_delay(429, RetryAfterSignal::Absent, 0), None);
        assert_eq!(retry_delay(503, RetryAfterSignal::Unusable, 0), None);
        // A named wait within the cap is a floor over backoff.
        assert_eq!(
            retry_delay(429, RetryAfterSignal::Wait(Duration::from_secs(30)), 0),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            retry_delay(429, RetryAfterSignal::Wait(Duration::ZERO), 0),
            Some(Duration::from_secs(1))
        );
        // Past the cap the error returns instead of a retry
        // sooner than the server asked — for 429 and 503 alike.
        assert_eq!(
            retry_delay(
                429,
                RetryAfterSignal::Wait(MAX_RETRY_AFTER + Duration::from_secs(1)),
                0
            ),
            None
        );
        assert_eq!(
            retry_delay(
                503,
                RetryAfterSignal::Wait(MAX_RETRY_AFTER + Duration::from_secs(1)),
                0
            ),
            None
        );
        // A 5xx without the header keeps the policy backoff; with
        // one, the named wait floors it.
        assert_eq!(
            retry_delay(503, RetryAfterSignal::Absent, 1),
            Some(Duration::from_secs(2))
        );
        assert_eq!(
            retry_delay(503, RetryAfterSignal::Wait(Duration::from_secs(10)), 1),
            Some(Duration::from_secs(10))
        );
    }

    #[test]
    fn parse_retry_after_delta_seconds_only() {
        let mut headers = ureq::http::HeaderMap::new();
        assert_eq!(parse_retry_after(&headers), RetryAfterSignal::Absent);
        headers.insert("retry-after", "30".parse().unwrap());
        assert_eq!(
            parse_retry_after(&headers),
            RetryAfterSignal::Wait(Duration::from_secs(30))
        );
        // The HTTP-date form and malformed values are unusable
        // (fail closed), never hand-parsed into a guess.
        headers.insert(
            "retry-after",
            "Wed, 21 Oct 2015 07:28:00 GMT".parse().unwrap(),
        );
        assert_eq!(parse_retry_after(&headers), RetryAfterSignal::Unusable);
        headers.insert("retry-after", "-5".parse().unwrap());
        assert_eq!(parse_retry_after(&headers), RetryAfterSignal::Unusable);
        // Overflow saturates past the cap, never wraps small.
        headers.insert("retry-after", "99999999999999999999999".parse().unwrap());
        assert_eq!(retry_delay(503, parse_retry_after(&headers), 0), None);
        // Repeated fields name the longest wait, and an
        // unusable field beside a usable one dominates: its
        // unread wait could exceed the named one.
        let mut headers = ureq::http::HeaderMap::new();
        headers.append("retry-after", "5".parse().unwrap());
        headers.append("retry-after", "60".parse().unwrap());
        assert_eq!(
            parse_retry_after(&headers),
            RetryAfterSignal::Wait(Duration::from_secs(60))
        );
        headers.append("retry-after", "soon".parse().unwrap());
        assert_eq!(parse_retry_after(&headers), RetryAfterSignal::Unusable);
        // The comma-combined form of repeated fields reads
        // the same way: the longest named wait wins, an
        // unusable or empty piece dominates, and saturation
        // at a week is preserved.
        for (value, expected) in [
            ("5,120", RetryAfterSignal::Wait(Duration::from_secs(120))),
            ("5, 120", RetryAfterSignal::Wait(Duration::from_secs(120))),
            ("120,5", RetryAfterSignal::Wait(Duration::from_secs(120))),
            ("60,soon", RetryAfterSignal::Unusable),
            ("soon,60", RetryAfterSignal::Unusable),
            ("5,,120", RetryAfterSignal::Unusable),
            ("5,", RetryAfterSignal::Unusable),
            (",5", RetryAfterSignal::Unusable),
            ("", RetryAfterSignal::Unusable),
            (
                "5,999999999999999999999999999999",
                RetryAfterSignal::Wait(Duration::from_secs(7 * 86_400)),
            ),
        ] {
            let mut headers = ureq::http::HeaderMap::new();
            headers.insert("retry-after", value.parse().unwrap());
            assert_eq!(
                parse_retry_after(&headers),
                expected,
                "Retry-After: {value}"
            );
        }
    }

    #[test]
    fn cadence_retry_delay_enforces_the_no_retry_decision() {
        let floor = Duration::from_millis(500);
        // Headerless 429 and unusable header refuse on any
        // kind; a past-cap wait refuses; a named wait floors
        // the cadence; absent on a transient kind keeps it.
        assert_eq!(
            cadence_retry_delay(RetryAfterSignal::Absent, ErrorKind::RateLimited, floor),
            None
        );
        assert_eq!(
            cadence_retry_delay(RetryAfterSignal::Unusable, ErrorKind::ServerError, floor),
            None
        );
        assert_eq!(
            cadence_retry_delay(
                RetryAfterSignal::Wait(Duration::from_secs(120)),
                ErrorKind::ServerError,
                floor
            ),
            None
        );
        assert_eq!(
            cadence_retry_delay(
                RetryAfterSignal::Wait(Duration::from_secs(2)),
                ErrorKind::RateLimited,
                floor
            ),
            Some(Duration::from_secs(2))
        );
        assert_eq!(
            cadence_retry_delay(RetryAfterSignal::Absent, ErrorKind::NotFound, floor),
            Some(floor)
        );
        // Combining legs keeps the longer wait; unusable
        // dominates a named wait.
        assert_eq!(
            RetryAfterSignal::Wait(Duration::from_secs(120))
                .combine(RetryAfterSignal::Wait(Duration::from_secs(1))),
            RetryAfterSignal::Wait(Duration::from_secs(120))
        );
        assert_eq!(
            RetryAfterSignal::Wait(Duration::from_secs(120)).combine(RetryAfterSignal::Unusable),
            RetryAfterSignal::Unusable
        );
    }

    #[test]
    fn put_file_retries_after_500() {
        // A 500 on the first attempt must be retried, and the retry
        // must return the 200 body: PUT is idempotent (re-PUTting the
        // same file stores the same bytes), so unlike POST a retry
        // cannot duplicate anything. The retry records a second
        // revision with identical content on a real server; the
        // counting server here only proves the retry happens.
        let (port, count, handle) = serve_500_then_ok();
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/source/home:alice/foo/foo.spec");
        assert_eq!(
            client
                .put_file(&url, "Name: foo\n", &Credentials::None)
                .unwrap(),
            "<status code=\"ok\" />"
        );
        handle.join().expect("server thread");
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn put_bytes_sends_octet_stream_body_verbatim() {
        let server = LoopbackServer::serve("<revision>1</revision>");
        let client = UreqClient::new(Timeout::default()).unwrap();
        // Bytes a text body could not carry in the general case — a
        // NUL byte and a multi-byte UTF-8 sequence — but still valid
        // UTF-8, so the loopback server's lossy recording preserves
        // them exactly (a non-UTF-8 byte flow is pinned at the
        // FakeHttp level, where the recorded body is a Vec<u8>, not
        // a String).
        let body: &[u8] = b"PK\x03\x04\x00binary\xc3\xa9";
        assert_eq!(
            client
                .put_bytes(&server.url(), body, &Credentials::None)
                .unwrap(),
            "<revision>1</revision>"
        );
        let request = server.request().expect("server recorded the request");
        assert!(
            request.starts_with("PUT /test HTTP/1.1\r\n"),
            "PUT method line wrong; request: {request}"
        );
        assert!(
            request
                .lines()
                .any(|l| l.eq_ignore_ascii_case("content-type: application/octet-stream")),
            "PUT bytes must carry Content-Type: application/octet-stream; request: {request}"
        );
        let sent_body = request
            .split("\r\n\r\n")
            .nth(1)
            .expect("request has a body");
        assert_eq!(sent_body.as_bytes(), body);
    }

    #[test]
    fn put_bytes_retries_after_500() {
        // A 500 on the first attempt must be retried, and the retry
        // must return the 200 body: PUT is idempotent (re-PUTting the
        // same file stores the same bytes), so like `put_file` a
        // transient failure cannot corrupt anything. The retry
        // records a second revision with identical content on a real
        // server; the counting server here only proves the retry
        // happens.
        let (port, count, handle) = serve_500_then_ok();
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/source/home:alice/foo/foo.bin");
        assert_eq!(
            client
                .put_bytes(&url, b"PK\x03\x04", &Credentials::None)
                .unwrap(),
            "<status code=\"ok\" />"
        );
        handle.join().expect("server thread");
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn put_file_path_streams_the_file_with_its_content_length() {
        // The file PUT streams from disk under a declared
        // Content-Length — never chunked, never buffered — so
        // a file past the in-memory body cap uploads whole
        // with the framing the OBS file PUT has always carried.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("foo.tar.gz");
        let body: &[u8] = b"PK\x03\x04\x00binary\xc3\xa9";
        std::fs::write(&path, body).unwrap();
        let server = LoopbackServer::serve("<revision>1</revision>");
        let client = UreqClient::new(Timeout::default()).unwrap();
        assert_eq!(
            client
                .put_file_path(&server.url(), &path, &Credentials::None)
                .unwrap(),
            "<revision>1</revision>"
        );
        let request = server.request().expect("server recorded the request");
        assert!(
            request.starts_with("PUT /test HTTP/1.1\r\n"),
            "PUT method line wrong; request: {request}"
        );
        assert!(
            request
                .lines()
                .any(|l| l.eq_ignore_ascii_case("content-type: application/octet-stream")),
            "PUT file path must carry Content-Type: application/octet-stream; request: {request}"
        );
        assert!(
            request
                .lines()
                .any(|l| l.eq_ignore_ascii_case(&format!("content-length: {}", body.len()))),
            "PUT file path must declare the file length; request: {request}"
        );
        assert!(
            !request
                .lines()
                .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:")),
            "PUT file path must not chunk; request: {request}"
        );
        let sent_body = request
            .split("\r\n\r\n")
            .nth(1)
            .expect("request has a body");
        assert_eq!(sent_body.as_bytes(), body);
    }

    #[test]
    fn put_file_path_retries_after_500_reopening_the_file() {
        // A retry re-opens the file and sends it from byte
        // zero: the first attempt consumed its reader, so a
        // shared reader would send an empty or truncated
        // second body.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("foo.bin");
        std::fs::write(&path, b"PK\x03\x04").unwrap();
        let (port, count, handle) = serve_500_then_ok();
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/source/home:alice/foo/foo.bin");
        assert_eq!(
            client
                .put_file_path(&url, &path, &Credentials::None)
                .unwrap(),
            "<status code=\"ok\" />"
        );
        handle.join().expect("server thread");
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn put_file_path_refuses_a_missing_or_non_regular_file() {
        // Validation runs before any request: a missing file
        // and a directory are input errors naming the path,
        // never a half-sent upload.
        let dir = tempfile::tempdir().unwrap();
        let client = UreqClient::new(Timeout::default()).unwrap();
        let missing = dir.path().join("missing.tar.gz");
        let err = client
            .put_file_path(
                "https://api.example.org/source/home:alice/foo/missing.tar.gz",
                &missing,
                &Credentials::None,
            )
            .expect_err("a missing file must refuse");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = client
            .put_file_path(
                "https://api.example.org/source/home:alice/foo/dir",
                dir.path(),
                &Credentials::None,
            )
            .expect_err("a directory must refuse");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn post_over_non_loopback_http_is_refused() {
        // Cleartext http to a real host must never carry a credential
        // — and a POST body must not reach it either. The refusal
        // happens before connecting.
        let client = UreqClient::new(Timeout::default()).unwrap();
        let err = client
            .post(
                "http://example.com/request?cmd=create",
                "<request/>",
                &Credentials::Basic {
                    username: "alice".to_string(),
                    password: "s3cr3t".into(),
                },
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn post_text_sends_plain_text_content_type() {
        // The changestate comment is plain text, not XML: the server
        // reads the raw body as the comment, so the header must say
        // what the body is.
        let server = RequestCapture::serve("<status code=\"ok\" />");
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server
            .url_for("/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1397897");
        assert_eq!(
            client
                .post_text(
                    &url,
                    "superseded by 1397897",
                    &Credentials::Basic {
                        username: "alice".to_string(),
                        password: "s3cr3t".into(),
                    }
                )
                .unwrap(),
            "<status code=\"ok\" />"
        );
        let (method, content_type, auth, received_body) = server.captured();
        assert_eq!(method, "POST");
        assert_eq!(content_type.as_deref(), Some("text/plain"));
        assert!(auth.is_some());
        assert_eq!(received_body, "superseded by 1397897");
    }

    // --- DELETE tests (branch-cleanup mutation) ---

    #[test]
    fn delete_sends_auth_and_returns_body() {
        let server = RequestCapture::serve("<status code=\"ok\" />");
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url_for("/source/home:scarabeus_iv/foo");
        assert_eq!(
            client
                .delete(
                    &url,
                    &Credentials::Basic {
                        username: "alice".to_string(),
                        password: "s3cr3t".into(),
                    }
                )
                .unwrap(),
            "<status code=\"ok\" />"
        );
        let (method, content_type, auth, received_body) = server.captured();
        assert_eq!(method, "DELETE");
        // A DELETE carries no body, so no Content-Type is sent.
        assert_eq!(content_type, None);
        use base64::Engine;
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("alice:s3cr3t")
        );
        assert_eq!(auth.as_deref(), Some(expected.as_str()));
        assert_eq!(received_body, "");
    }

    #[test]
    fn mutations_request_xml_from_the_api() {
        // Every mutation asks for XML, the same defence as GET: the owner
        // search proved a dual-routed path serves the WebUI HTML page
        // unless the request asks for XML. Mutations ask for XML too,
        // as a preventive measure.
        let client = UreqClient::new(Timeout::default()).unwrap();
        let accept_of = |request: &str| {
            let headers = match request.split_once("\r\n\r\n") {
                Some((headers, _)) => headers,
                None => request,
            };
            headers
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("accept:"))
                .map(|l| l["accept:".len()..].trim().to_string())
        };

        let server = LoopbackServer::serve("created");
        assert_eq!(
            client
                .post(&server.url(), "<request/>", &Credentials::None)
                .unwrap(),
            "created"
        );
        let recorded = server.request().expect("a request arrived");
        assert_eq!(
            accept_of(&recorded).as_deref(),
            Some("application/xml"),
            "mutation must ask for XML; recorded request: {recorded}"
        );

        let server = LoopbackServer::serve("<status code=\"ok\" />");
        assert_eq!(
            client
                .put(&server.url(), "<project/>", &Credentials::None)
                .unwrap(),
            "<status code=\"ok\" />"
        );
        let recorded = server.request().expect("a request arrived");
        assert_eq!(
            accept_of(&recorded).as_deref(),
            Some("application/xml"),
            "mutation must ask for XML; recorded request: {recorded}"
        );

        let server = LoopbackServer::serve("<status code=\"ok\" />");
        assert_eq!(
            client.delete(&server.url(), &Credentials::None).unwrap(),
            "<status code=\"ok\" />"
        );
        let recorded = server.request().expect("a request arrived");
        assert_eq!(
            accept_of(&recorded).as_deref(),
            Some("application/xml"),
            "mutation must ask for XML; recorded request: {recorded}"
        );

        let server = LoopbackServer::serve("created");
        assert_eq!(
            client
                .post_text(&server.url(), "superseded by 42", &Credentials::None)
                .unwrap(),
            "created"
        );
        let recorded = server.request().expect("a request arrived");
        assert_eq!(
            accept_of(&recorded).as_deref(),
            Some("application/xml"),
            "mutation must ask for XML; recorded request: {recorded}"
        );

        let server = LoopbackServer::serve("<status code=\"ok\" />");
        assert_eq!(
            client
                .put_file(
                    &server.url(),
                    "Name: foo\nVersion: 1.0\n",
                    &Credentials::None
                )
                .unwrap(),
            "<status code=\"ok\" />"
        );
        let recorded = server.request().expect("a request arrived");
        assert_eq!(
            accept_of(&recorded).as_deref(),
            Some("application/xml"),
            "mutation must ask for XML; recorded request: {recorded}"
        );

        let server = LoopbackServer::serve("created");
        assert_eq!(client.post_json(&server.url(), "{}").unwrap(), "created");
        let recorded = server.request().expect("a request arrived");
        assert_eq!(
            accept_of(&recorded).as_deref(),
            Some("application/xml"),
            "mutation must ask for XML; recorded request: {recorded}"
        );
    }

    #[test]
    fn delete_is_never_retried() {
        // A 500 must come back as a ServerError after exactly ONE
        // attempt: a retried DELETE cannot tell "the first attempt
        // never ran" from "the first attempt deleted it and the
        // response was lost", so a second attempt would 404 and read
        // a successful delete as a failure.
        let (port, count, handle) = serve_counting_500();
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/source/home:scarabeus_iv/foo");
        let err = client.delete(&url, &Credentials::None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        handle.join().expect("server thread");
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn delete_json_with_sends_json_body_and_auth() {
        let server = RequestCapture::serve("");
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url_for("/repos/geectl/probe/pulls/1/requested_reviewers");
        assert_eq!(
            client
                .delete_json_with(
                    &url,
                    "{\"reviewers\":[\"bob\"],\"team_reviewers\":[]}",
                    &Credentials::Bearer {
                        token: "tok3n".into()
                    },
                )
                .unwrap(),
            ""
        );
        let (method, content_type, auth, received_body) = server.captured();
        assert_eq!(method, "DELETE");
        assert_eq!(content_type.as_deref(), Some("application/json"));
        // captured() carries the raw header, unlike
        // server.authorization() which redacts the token.
        assert_eq!(auth.as_deref(), Some("Bearer tok3n"));
        assert_eq!(
            received_body,
            "{\"reviewers\":[\"bob\"],\"team_reviewers\":[]}"
        );
    }

    #[test]
    fn delete_json_with_is_never_retried() {
        // The same single-attempt rule as delete: a 500 must come
        // back as a ServerError after exactly ONE attempt.
        let (port, count, handle) = serve_counting_500();
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/repos/geectl/probe/pulls/1/requested_reviewers");
        let err = client
            .delete_json_with(&url, "{}", &Credentials::None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        handle.join().expect("server thread");
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn delete_xml_with_body_sends_xml_body_and_auth() {
        let server = RequestCapture::serve("");
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url_for("/staging/openSUSE:Factory/excluded_requests");
        assert_eq!(
            client
                .delete_xml_with_body(
                    &url,
                    "<excluded_requests><request id=\"123\"/></excluded_requests>",
                    &Credentials::Bearer {
                        token: "probe-token".into(),
                    },
                )
                .unwrap(),
            ""
        );
        let (method, content_type, auth, received_body) = server.captured();
        assert_eq!(method, "DELETE");
        assert_eq!(content_type.as_deref(), Some("application/xml"));
        assert_eq!(auth.as_deref(), Some("Bearer probe-token"));
        assert_eq!(
            received_body,
            "<excluded_requests><request id=\"123\"/></excluded_requests>"
        );
    }

    #[test]
    fn delete_xml_with_body_is_never_retried() {
        let (port, count, handle) = serve_counting_500();
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/staging/openSUSE:Factory/excluded_requests");
        let err = client
            .delete_xml_with_body(&url, "<excluded_requests/>", &Credentials::None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        handle.join().expect("server thread");
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn patch_json_with_sends_json_body_and_auth() {
        let server = RequestCapture::serve("");
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = server.url_for("/repos/openSUSE/geectl/issues/122");
        assert_eq!(
            client
                .patch_json_with(
                    &url,
                    "{\"state\":\"closed\"}",
                    &Credentials::Bearer {
                        token: "patch-test-token".into(),
                    },
                )
                .unwrap(),
            ""
        );
        let (method, content_type, auth, received_body) = server.captured();
        assert_eq!(method, "PATCH");
        assert_eq!(content_type.as_deref(), Some("application/json"));
        // captured() carries the raw header, unlike
        // server.authorization() which redacts the token.
        assert_eq!(auth.as_deref(), Some("Bearer patch-test-token"));
        assert_eq!(received_body, "{\"state\":\"closed\"}");
    }

    #[test]
    fn patch_json_with_maps_404_to_not_found() {
        let server = LoopbackServer::serve_status("no such issue", 404);
        let client = UreqClient::with_auth(Timeout::default(), None).unwrap();
        let err = client
            .patch_json_with(&server.url(), "{}", &Credentials::None)
            .expect_err("a 404 PATCH must fail");
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn patch_json_with_is_never_retried() {
        // The same single-attempt rule as POST and DELETE: a 500
        // must come back as a ServerError after exactly ONE attempt.
        let (port, count, handle) = serve_counting_500();
        let client = UreqClient::new(Timeout::default()).unwrap();
        let url = format!("http://127.0.0.1:{port}/repos/openSUSE/geectl/issues/122");
        let err = client
            .patch_json_with(&url, "{}", &Credentials::None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        handle.join().expect("server thread");
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn delete_over_non_loopback_http_is_refused() {
        // Cleartext http to a real host must never carry a credential.
        // The refusal happens before connecting.
        let client = UreqClient::new(Timeout::default()).unwrap();
        let err = client
            .delete(
                "http://example.com/source/home:scarabeus_iv/foo",
                &Credentials::Basic {
                    username: "alice".to_string(),
                    password: "s3cr3t".into(),
                },
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    // --- Debug channel tests (fixture transports, never a live server) ---

    /// The lines a captured sink recorded, as owned strings.
    fn take_debug_lines(lines: &std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> Vec<String> {
        lines.lock().unwrap().clone()
    }

    /// Debug lines with the per-attempt duration stripped: durations
    /// are real timing, so an exact-line assertion must not depend
    /// on them.
    fn debug_lines_without_durations(lines: &[String]) -> Vec<String> {
        lines
            .iter()
            .map(|line| match (line.find(" in "), line.find(" (attempt")) {
                (Some(start), Some(end)) if start < end => {
                    format!("{}{}", &line[..start], &line[end..])
                }
                _ => line.clone(),
            })
            .collect()
    }

    #[test]
    fn debug_off_records_no_lines() {
        let server = LoopbackServer::serve("hello");
        let (debug, lines) = Debug::captured(false, false);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        assert_eq!(client.get(&server.url()).unwrap(), "hello");
        assert!(take_debug_lines(&lines).is_empty());
    }

    #[test]
    fn debug_on_records_attempt_lines_for_500_then_200() {
        let (port, count, handle) = serve_500_then_ok();
        let (debug, lines) = Debug::captured(true, false);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        let url = format!("http://127.0.0.1:{port}/public/source/openSUSE:Factory/foo");
        assert_eq!(client.get(&url).unwrap(), "<status code=\"ok\" />");
        handle.join().expect("server thread");
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(
            debug_lines_without_durations(&take_debug_lines(&lines)),
            vec![
                "decision: read via /public/source (no credentials)".to_string(),
                "http: GET /public/source/openSUSE:Factory/foo -> 500 (attempt 1/4, retry in 1s: transient status 500)"
                    .to_string(),
                "http: GET /public/source/openSUSE:Factory/foo -> 200 (attempt 2/4)".to_string(),
            ]
        );
    }

    #[test]
    fn debug_on_records_one_line_for_404() {
        // A 404 is not retryable: one attempt line, no retry note,
        // no exhaustion line.
        let server = LoopbackServer::serve_status("missing", 404);
        let (debug, lines) = Debug::captured(true, false);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        let url = format!(
            "http://127.0.0.1:{}/public/source/openSUSE:Factory/foo",
            server.port
        );
        let err = client.get(&url).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(
            debug_lines_without_durations(&take_debug_lines(&lines)),
            vec![
                "decision: read via /public/source (no credentials)".to_string(),
                "http: GET /public/source/openSUSE:Factory/foo -> 404 (attempt 1/4)".to_string(),
            ]
        );
    }

    #[test]
    fn debug_on_records_exhaustion_after_retries() {
        // Four attempts (1s + 2s + 4s of backoff), then the
        // exhaustion line naming the last status.
        let server = CountingServer::serve_status("error", 500);
        let (debug, lines) = Debug::captured(true, false);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        let url = format!(
            "http://127.0.0.1:{}/public/source/openSUSE:Factory/foo",
            server.port
        );
        let err = client.get(&url).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(server.hits(), 4);
        assert_eq!(
            debug_lines_without_durations(&take_debug_lines(&lines)),
            vec![
                "decision: read via /public/source (no credentials)".to_string(),
                "http: GET /public/source/openSUSE:Factory/foo -> 500 (attempt 1/4, retry in 1s: transient status 500)"
                    .to_string(),
                "http: GET /public/source/openSUSE:Factory/foo -> 500 (attempt 2/4, retry in 2s: transient status 500)"
                    .to_string(),
                "http: GET /public/source/openSUSE:Factory/foo -> 500 (attempt 3/4, retry in 4s: transient status 500)"
                    .to_string(),
                "http: GET /public/source/openSUSE:Factory/foo -> 500 (attempt 4/4)".to_string(),
                "http: GET /public/source/openSUSE:Factory/foo failed after 4 attempts (last: 500)"
                    .to_string(),
            ]
        );
    }

    #[test]
    fn retry_outcome_names_the_summary_when_present() {
        assert_eq!(
            retry_outcome(503, Some("Service unavailable")),
            "503: Service unavailable"
        );
        assert_eq!(retry_outcome(503, None), "503");
    }

    #[test]
    fn debug_on_records_summary_in_retry_lines_for_transient_statuses() {
        // A retryable status whose error body carries an OBS
        // <summary> logs the summary in every retry line and the
        // exhaustion line, not just the returned error: the summary
        // is the server's diagnosis, and a bare code does not say
        // why the server refused. 408 retries as Timeout and
        // 5xx as ServerError; 429 without Retry-After returns
        // after one attempt as RateLimited.
        for (status, summary, body, kind) in [
            (
                408,
                "Request timed out",
                "<status code=\"408\"><summary>Request timed out</summary></status>",
                ErrorKind::Timeout,
            ),
            (
                429,
                "Too many requests",
                "<status code=\"429\"><summary>Too many requests</summary></status>",
                ErrorKind::RateLimited,
            ),
            (
                503,
                "Service unavailable",
                "<status code=\"503\"><summary>Service unavailable</summary></status>",
                ErrorKind::ServerError,
            ),
        ] {
            let server = CountingServer::serve_status(body, status);
            let (debug, lines) = Debug::captured(true, false);
            let client = UreqClient::new(Timeout::default())
                .unwrap()
                .with_debug(debug);
            let url = format!(
                "http://127.0.0.1:{}/public/source/openSUSE:Factory/foo",
                server.port
            );
            let err = client.get(&url).unwrap_err();
            assert_eq!(err.kind(), kind, "status {status}");
            assert!(
                err.to_string().contains(summary),
                "status {status}: the returned error must carry the summary; got {err}"
            );
            if status == 429 {
                // No Retry-After: one attempt, no retry lines,
                // and the summary still rides the attempt line
                // and the returned error.
                assert_eq!(server.hits(), 1, "status {status}");
                assert_eq!(
                    debug_lines_without_durations(&take_debug_lines(&lines)),
                    vec![
                        "decision: read via /public/source (no credentials)".to_string(),
                        format!(
                            "http: GET /public/source/openSUSE:Factory/foo -> {status}: {summary} (attempt 1/4)"
                        ),
                    ],
                    "status {status}"
                );
                continue;
            }
            assert_eq!(server.hits(), 4, "status {status}");
            assert_eq!(
                debug_lines_without_durations(&take_debug_lines(&lines)),
                vec![
                    "decision: read via /public/source (no credentials)".to_string(),
                    format!(
                        "http: GET /public/source/openSUSE:Factory/foo -> {status}: {summary} (attempt 1/4, retry in 1s: transient status {status})"
                    ),
                    format!(
                        "http: GET /public/source/openSUSE:Factory/foo -> {status}: {summary} (attempt 2/4, retry in 2s: transient status {status})"
                    ),
                    format!(
                        "http: GET /public/source/openSUSE:Factory/foo -> {status}: {summary} (attempt 3/4, retry in 4s: transient status {status})"
                    ),
                    format!(
                        "http: GET /public/source/openSUSE:Factory/foo -> {status}: {summary} (attempt 4/4)"
                    ),
                    format!(
                        "http: GET /public/source/openSUSE:Factory/foo failed after 4 attempts (last: {status}: {summary})"
                    ),
                ],
                "status {status}"
            );
        }
    }

    #[test]
    fn debug_on_records_summary_in_put_retry_lines() {
        // The PUT retry arm logs the summary the same way: a
        // summary-bearing 503 names its diagnosis in the retry
        // lines and the exhaustion line.
        let body = "<status code=\"503\"><summary>Service unavailable</summary></status>";
        let server = CountingServer::serve_status(body, 503);
        let (debug, lines) = Debug::captured(true, false);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        let err = client
            .put(&server.url(), "<project/>", &Credentials::None)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(server.hits(), 4);
        let lines = debug_lines_without_durations(&take_debug_lines(&lines));
        assert!(
            lines.iter().any(|l| l
                == "http: PUT /test -> 503: Service unavailable (attempt 1/4, retry in 1s: transient status 503)"),
            "the first retry line must carry the summary; lines: {lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l
                    == "http: PUT /test failed after 4 attempts (last: 503: Service unavailable)"),
            "the exhaustion line must carry the summary; lines: {lines:?}"
        );
    }

    #[test]
    fn debug_on_records_body_failure_line_for_severed_read() {
        // A 200 whose body severs mid-read emits two lines for the
        // attempt: the status line when the headers arrive, then a
        // body-failure line naming the retry — the body read is a
        // separate event from the status, not a second attempt.
        let body = vec![b'b'; 200 * 1024];
        let (port, count, server) = serve_download(body, DownloadBehavior::SeverOnce);
        let (debug, lines) = Debug::captured(true, false);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        let url = format!("http://127.0.0.1:{port}/public/source/openSUSE:Factory/foo");
        let read = client.get(&url).unwrap();
        assert_eq!(read.len(), 200 * 1024);
        server.join().expect("server thread");
        assert_eq!(count.load(Ordering::SeqCst), 2);
        assert_eq!(
            debug_lines_without_durations(&take_debug_lines(&lines)),
            vec![
                "decision: read via /public/source (no credentials)".to_string(),
                "http: GET /public/source/openSUSE:Factory/foo -> 200 (attempt 1/4)".to_string(),
                "http: GET /public/source/openSUSE:Factory/foo -> network error (attempt 1/4, retry in 1s: body read failed)".to_string(),
                "http: GET /public/source/openSUSE:Factory/foo -> 200 (attempt 2/4)".to_string(),
            ]
        );
    }

    #[test]
    fn debug_endpoint_reports_authenticated_reads() {
        let server = LoopbackServer::serve("hello");
        let (debug, lines) = Debug::captured(true, false);
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Basic {
                username: "alice".to_string(),
                password: "s3cr3t".into(),
            }))),
        )
        .unwrap()
        .with_debug(debug);
        let url = format!("http://127.0.0.1:{}/source", server.port);
        assert_eq!(client.get(&url).unwrap(), "hello");
        let lines = take_debug_lines(&lines);
        assert!(
            lines
                .iter()
                .any(|l| l == "decision: read via /source (authenticated)"),
            "lines: {lines:?}"
        );
        // The fixture credential never reaches a debug line.
        assert!(!lines.iter().any(|l| l.contains("s3cr3t")));
    }

    #[test]
    fn debug_endpoint_reports_bearer_reads_without_the_token() {
        // The Bearer leg of the never-logged rule: a
        // token-authenticated read reports "authenticated" on the
        // debug channel, and the token value never reaches a debug
        // line.
        let server = LoopbackServer::serve("hello");
        let (debug, lines) = Debug::captured(true, false);
        let client = UreqClient::with_auth(
            Timeout::default(),
            Some(Box::new(FixedAuth(Credentials::Bearer {
                token: "fixture-token".into(),
            }))),
        )
        .unwrap()
        .with_debug(debug);
        let url = format!("http://127.0.0.1:{}/source", server.port);
        assert_eq!(client.get(&url).unwrap(), "hello");
        let lines = take_debug_lines(&lines);
        assert!(
            lines
                .iter()
                .any(|l| l == "decision: read via /source (authenticated)"),
            "lines: {lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains("fixture-token")));
    }

    #[test]
    fn debug_body_absent_by_default() {
        // Default debug never prints bodies: the response body (and
        // the fake credential in it) stays out of the channel.
        let server = LoopbackServer::serve("<auth password=\"hunter2-fake\" />");
        let (debug, lines) = Debug::captured(true, false);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        assert_eq!(
            client.get(&server.url()).unwrap(),
            "<auth password=\"hunter2-fake\" />"
        );
        let lines = take_debug_lines(&lines);
        assert!(!lines.iter().any(|l| l.contains("body")));
        assert!(!lines.iter().any(|l| l.contains("hunter2-fake")));
    }

    #[test]
    fn debug_body_present_only_behind_debug_body() {
        let server = LoopbackServer::serve("<auth password=\"hunter2-fake\" />");
        let (debug, lines) = Debug::captured(true, true);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        assert_eq!(
            client.get(&server.url()).unwrap(),
            "<auth password=\"hunter2-fake\" />"
        );
        let lines = take_debug_lines(&lines);
        assert!(
            lines.iter().any(|l| l.contains("response body")),
            "lines: {lines:?}"
        );
        // The fake credential appears nowhere; the redaction marker does.
        assert!(!lines.iter().any(|l| l.contains("hunter2-fake")));
        assert!(lines.iter().any(|l| l.contains("[redacted]")));
    }

    #[test]
    fn debug_body_redacts_request_bodies() {
        let server = LoopbackServer::serve("<status code=\"ok\" />");
        let (debug, lines) = Debug::captured(true, true);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        let body = "<request><auth password=\"hunter2-fake\" /></request>";
        assert_eq!(
            client
                .post(&server.url(), body, &Credentials::None)
                .unwrap(),
            "<status code=\"ok\" />"
        );
        let lines = take_debug_lines(&lines);
        assert!(
            lines.iter().any(|l| l.contains("request body")),
            "lines: {lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains("hunter2-fake")));
    }

    #[test]
    fn debug_body_redacts_credentialed_url_in_request_body() {
        // A credentialed scmsync URL in a request body must not
        // reach the --debug-body channel verbatim: the username
        // is not a credential name, so only the URL redaction
        // in the body preview saves it.
        let server = LoopbackServer::serve("<status code=\"ok\" />");
        let (debug, lines) = Debug::captured(true, true);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        let body = "<package><scmsync>https://alice:MARKER@github.com/openSUSE/foo#main</scmsync></package>";
        assert_eq!(
            client
                .post(&server.url(), body, &Credentials::None)
                .unwrap(),
            "<status code=\"ok\" />"
        );
        let lines = take_debug_lines(&lines);
        let body_lines: Vec<_> = lines
            .iter()
            .filter(|l| l.contains("request body"))
            .collect();
        assert!(!body_lines.is_empty(), "lines: {lines:?}");
        assert!(
            !body_lines.iter().any(|l| l.contains("MARKER")),
            "lines: {lines:?}"
        );
        assert!(
            body_lines
                .iter()
                .any(|l| l.contains("https://github.com/openSUSE/foo#main")),
            "lines: {lines:?}"
        );
    }

    #[test]
    fn debug_body_never_dumps_binary_bodies() {
        let body = format!("ok{}binary", char::from(0));
        let server = LoopbackServer::serve(Box::leak(body.clone().into_boxed_str()));
        let (debug, lines) = Debug::captured(true, true);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        assert_eq!(client.get(&server.url()).unwrap(), body);
        let lines = take_debug_lines(&lines);
        assert!(
            lines.iter().any(|l| l.contains("<binary body, 9 bytes>")),
            "lines: {lines:?}"
        );
    }

    #[test]
    fn debug_body_marks_non_utf8_response_bodies() {
        // A non-UTF-8 response still errors exactly as before
        // (ServerError), but the binary marker line is emitted first,
        // so the transcript shows the body was binary rather than
        // absent.
        let (debug, lines) = Debug::captured(true, true);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        let err = client
            .read_response_body(
                std::io::Cursor::new(vec![0xFF; 4]),
                "GET",
                "https://api.opensuse.org/source/foo",
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        let lines = take_debug_lines(&lines);
        assert!(
            lines
                .iter()
                .any(|l| l
                    == "http: GET /source/foo response body (4 bytes): <binary body, 4 bytes>"),
            "lines: {lines:?}"
        );
    }

    #[test]
    fn debug_attempt_line_precedes_non_utf8_response_body_error() {
        // F-H probe: a 200 whose body is not valid UTF-8 errors
        // (ServerError), but the attempt line must come before the
        // binary marker, so the transcript shows which attempt the
        // marker belongs to. The caller emits the attempt line
        // before the body read: on a read error the marker is the
        // only body line and follows its attempt line.
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
            .to_vec();
        response.extend_from_slice(&[0xFF; 4]);
        let server = LoopbackServer::serve_raw(response);
        let (debug, lines) = Debug::captured(true, true);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        let err = client.get(&server.url()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(
            debug_lines_without_durations(&take_debug_lines(&lines)),
            vec![
                "decision: read via /test (no credentials)".to_string(),
                "http: GET /test -> 200 (attempt 1/4)".to_string(),
                "http: GET /test response body (4 bytes): <binary body, 4 bytes>".to_string(),
            ]
        );
    }

    #[test]
    fn debug_body_marker_absent_without_debug_body() {
        // The marker is a body line: without `--debug-body` there is
        // no marker, and the error is still the same ServerError.
        let (debug, lines) = Debug::captured(true, false);
        let client = UreqClient::new(Timeout::default())
            .unwrap()
            .with_debug(debug);
        let err = client
            .read_response_body(
                std::io::Cursor::new(vec![0xFF; 4]),
                "GET",
                "https://api.opensuse.org/source/foo",
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(take_debug_lines(&lines).is_empty());
    }

    /// A fake HTTP CONNECT proxy: accepts one connection, answers
    /// the CONNECT with `200 Connection Established`, then records
    /// the request sent through the tunnel and answers it. ureq
    /// tunnels every proxied request through CONNECT — even plain
    /// HTTP targets — so a single-shot server cannot stand in for
    /// a proxy: the handshake and the request are two exchanges on
    /// one connection.
    struct ConnectProxyServer {
        port: u16,
        handle: std::thread::JoinHandle<Option<(String, String)>>,
    }

    impl ConnectProxyServer {
        fn serve(body: &'static str) -> Self {
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            Self::serve_raw(response.into_bytes())
        }

        /// Answer the tunneled request with raw `response` bytes:
        /// for responses the plain `serve` cannot express, such as
        /// a chunked body.
        fn serve_raw(response: Vec<u8>) -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind proxy server");
            listener.set_nonblocking(true).expect("nonblocking");
            let port = listener.local_addr().expect("local addr").port();
            let handle = crate::env::spawn_thread(move || {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break Some(stream),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if std::time::Instant::now() > deadline {
                                break None;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        Err(_) => break None,
                    }
                }?;
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                use std::io::Write;
                let connect = read_request(&mut stream).into_bytes();
                let connect = String::from_utf8_lossy(&connect).into_owned();
                let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                let _ = stream.flush();
                let tunneled = read_request(&mut stream).into_bytes();
                let tunneled = String::from_utf8_lossy(&tunneled).into_owned();
                let _ = stream.write_all(&response);
                Some((connect, tunneled))
            });
            ConnectProxyServer { port, handle }
        }

        fn requests(self) -> Option<(String, String)> {
            self.handle.join().ok().flatten()
        }
    }

    #[test]
    fn proxy_is_used_for_requests() {
        // The client must tunnel through the proxy: a CONNECT to
        // the target host first, then the request itself through
        // the tunnel. The proxy's answer is what the client
        // returns. The proxy URL carries userinfo, which ureq sends
        // as `Proxy-Authorization: Basic` on CONNECT.
        let proxy = ConnectProxyServer::serve("proxied");
        let proxy_url = format!("http://user:pass@127.0.0.1:{}", proxy.port);
        let client = UreqClient::with_auth_and_proxy(
            Timeout::default(),
            None,
            Some(ureq::Proxy::new(&proxy_url).unwrap()),
        )
        .unwrap();
        assert_eq!(client.get("http://example.com/test").unwrap(), "proxied");
        let (connect, tunneled) = proxy.requests().expect("requests reached the proxy");
        assert!(
            connect.starts_with("CONNECT example.com:80 "),
            "unexpected CONNECT line: {connect}"
        );
        assert!(
            connect.contains("Proxy-Authorization: Basic dXNlcjpwYXNz"),
            "CONNECT lacks proxy credentials: {connect}"
        );
        assert!(
            tunneled.starts_with("GET /test "),
            "unexpected tunneled request: {tunneled}"
        );
    }

    #[test]
    fn ranged_200_chunked_identity_through_connect_proxy_reads() {
        // The proxy's `200 Connection Established` never reaches
        // the recorder — the inner connector consumes it during
        // the handshake — so the origin's identity chunked
        // response records as identity and reads.
        let body = b"hello";
        let response = raw_chunked_response("200 OK", &[("Transfer-Encoding", "chunked")], body);
        let proxy = ConnectProxyServer::serve_raw(response);
        let proxy_url = format!("http://127.0.0.1:{}", proxy.port);
        let client = UreqClient::with_auth_and_proxy(
            Timeout::default(),
            None,
            Some(ureq::Proxy::new(&proxy_url).unwrap()),
        )
        .unwrap();
        let outcome = client.get_bytes_with_headers(
            "http://example.com/test",
            &Credentials::None,
            &[("Range", "bytes=0-4")],
            5,
        );
        assert_eq!(outcome.unwrap(), body);
        let (connect, tunneled) = proxy.requests().expect("requests reached the proxy");
        assert!(
            connect.starts_with("CONNECT example.com:80 "),
            "unexpected CONNECT line: {connect}"
        );
        assert!(
            tunneled.starts_with("GET /test "),
            "unexpected tunneled request: {tunneled}"
        );
    }

    #[test]
    fn ranged_200_chunked_gzip_through_connect_proxy_is_a_server_error() {
        // The load-bearing side: had the recorder seen the
        // proxy's `200` first, it would have stopped with the
        // proxy's identity coding and the origin's gzip coding
        // would never record — the coded chunked body would read
        // as the file. The origin's gzip records instead, and the
        // guard refuses.
        let response = raw_chunked_response(
            "200 OK",
            &[
                ("Content-Encoding", "gzip"),
                ("Transfer-Encoding", "chunked"),
            ],
            &GZIPPED_ABCDEFGH,
        );
        let proxy = ConnectProxyServer::serve_raw(response);
        let proxy_url = format!("http://127.0.0.1:{}", proxy.port);
        let client = UreqClient::with_auth_and_proxy(
            Timeout::default(),
            None,
            Some(ureq::Proxy::new(&proxy_url).unwrap()),
        )
        .unwrap();
        let err = client
            .get_bytes_with_headers(
                "http://example.com/test",
                &Credentials::None,
                &[("Range", "bytes=0-4")],
                28,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("does not establish identity encoding"),
            "refusal names the identity proof: {err}"
        );
        let (connect, tunneled) = proxy.requests().expect("requests reached the proxy");
        assert!(
            connect.starts_with("CONNECT example.com:80 "),
            "unexpected CONNECT line: {connect}"
        );
        assert!(
            tunneled.starts_with("GET /test "),
            "unexpected tunneled request: {tunneled}"
        );
    }

    #[test]
    fn explicit_proxy_tunnels_plain_http() {
        // A plain `Proxy::new` proxy cannot set tunnelling, so
        // the client normalises it: plain HTTP goes through
        // CONNECT, not absolute-form forwarding. A caller-built
        // proxy carrying a `NO_PROXY` list is kept as given.
        for url in [
            "http://127.0.0.1:9",
            // No explicit port and punctuated credentials are
            // non-canonical URIs the builder never emits; they
            // still normalise.
            "http://proxy.example.com",
            "http://user.name:pa-ss_1.2~@127.0.0.1:9",
        ] {
            let proxy = ureq::Proxy::new(url).unwrap();
            let client =
                UreqClient::with_auth_and_proxy(Timeout::default(), None, Some(proxy)).unwrap();
            assert!(
                client.agent.config().proxy().unwrap().force_tunnel(),
                "{url}"
            );
        }
        let proxy = ureq::Proxy::builder(ureq::ProxyProtocol::Http)
            .host("127.0.0.1")
            .port(9)
            .no_proxy("127.0.0.1")
            .build()
            .unwrap();
        let client =
            UreqClient::with_auth_and_proxy(Timeout::default(), None, Some(proxy)).unwrap();
        assert!(!client.agent.config().proxy().unwrap().force_tunnel());
    }

    #[test]
    fn no_proxy_bypasses_the_proxy() {
        // A dead proxy (nothing listening on port 9) with
        // `no_proxy` covering the loopback target: the request
        // must go direct and succeed.
        let server = LoopbackServer::serve("hello");
        let proxy = ureq::Proxy::builder(ureq::ProxyProtocol::Http)
            .host("127.0.0.1")
            .port(9)
            .no_proxy("127.0.0.1")
            .build()
            .unwrap();
        let client =
            UreqClient::with_auth_and_proxy(Timeout::default(), None, Some(proxy)).unwrap();
        assert_eq!(client.get(&server.url()).unwrap(), "hello");
        assert!(server.request().is_some());
    }

    /// Pin every proxy variable unset, so the ambient
    /// environment cannot change what the client picks up.
    pub(crate) fn pin_proxy_env_unset() -> Vec<RestoreVar> {
        [
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "NO_PROXY",
            "no_proxy",
        ]
        .iter()
        .map(|name| RestoreVar::remove(name))
        .collect()
    }

    #[test]
    fn default_client_reflects_proxy_env() {
        // The default client reflects the pinned environment:
        // no proxy variables, no proxy; a pinned variable is
        // the proxy, in the documented precedence order, with
        // a malformed URI skipped for the next variable.
        let _env = pin_proxy_env_unset();
        let client = UreqClient::new(Timeout::default()).unwrap();
        assert!(client.agent.config().proxy().is_none());
        {
            let _all = RestoreVar::set("ALL_PROXY", "http://127.0.0.1:9");
            let _https = RestoreVar::set("HTTPS_PROXY", "http://127.0.0.1:10");
            let client = UreqClient::new(Timeout::default()).unwrap();
            let proxy = client.agent.config().proxy().expect("a proxy");
            assert_eq!(proxy.host(), "127.0.0.1");
            assert_eq!(proxy.port(), 9);
            // Plain HTTP tunnels with CONNECT, as before ureq
            // 3.6.1 made absolute-form forwarding the default.
            assert!(proxy.force_tunnel());
        }
        {
            let _all = RestoreVar::set("ALL_PROXY", "http://[::1");
            let _https = RestoreVar::set("HTTPS_PROXY", "http://127.0.0.1:10");
            let client = UreqClient::new(Timeout::default()).unwrap();
            let proxy = client.agent.config().proxy().expect("a proxy");
            assert_eq!(proxy.port(), 10);
        }
        {
            let _http = RestoreVar::set("http_proxy", "socks5h://user:pass@[::1]:11");
            let _no_proxy = RestoreVar::set("NO_PROXY", "example.com");
            let client = UreqClient::new(Timeout::default()).unwrap();
            let proxy = client.agent.config().proxy().expect("a proxy");
            assert_eq!(proxy.protocol(), ureq::ProxyProtocol::Socks5h);
            assert_eq!(proxy.port(), 11);
            assert_eq!(proxy.username(), Some("user"));
            assert_eq!(proxy.password(), Some("pass"));
            assert!(!proxy.resolve_target());
            assert!(proxy.uri().to_string().contains("[::1]"), "{}", proxy.uri());
        }
    }

    #[test]
    fn pinned_no_proxy_bypasses_the_proxy() {
        // A dead pinned proxy with `NO_PROXY` covering the
        // loopback target: the request goes direct. An empty
        // `NO_PROXY` is still the list — `no_proxy` is not
        // consulted behind it — so the same request then fails
        // against the dead proxy.
        let _env = pin_proxy_env_unset();
        let _all = RestoreVar::set("ALL_PROXY", "http://127.0.0.1:9");
        let server = LoopbackServer::serve("hello");
        let url = server.url();
        {
            let _no_proxy = RestoreVar::set("NO_PROXY", "127.0.0.1");
            let client = UreqClient::new(Timeout::default()).unwrap();
            assert_eq!(client.get(&url).unwrap(), "hello");
            assert!(server.request().is_some());
        }
        {
            let _no_proxy = RestoreVar::set("NO_PROXY", "");
            let _lower = RestoreVar::set("no_proxy", "127.0.0.1");
            let client = UreqClient::new(Timeout::default()).unwrap();
            assert!(client.get(&url).is_err());
        }
    }

    #[test]
    fn loopback_target_goes_through_the_proxy() {
        // A loopback target with no `NO_PROXY` entry: the request
        // must tunnel through the proxy, not go direct — the
        // proxy's answer is what the client returns, not the
        // loopback server's. The proxy is built by hand, so the
        // process environment cannot exempt the target.
        let proxy = ConnectProxyServer::serve("proxied");
        let proxy_url = format!("http://127.0.0.1:{}", proxy.port);
        let client = UreqClient::with_auth_and_proxy(
            Timeout::default(),
            None,
            Some(ureq::Proxy::new(&proxy_url).unwrap()),
        )
        .unwrap();
        let target = LoopbackServer::serve("hello");
        assert_eq!(client.get(&target.url()).unwrap(), "proxied");
        let (connect, tunneled) = proxy.requests().expect("requests reached the proxy");
        assert!(
            connect.starts_with("CONNECT 127.0.0.1:"),
            "unexpected CONNECT line: {connect}"
        );
        assert!(
            tunneled.starts_with("GET /test "),
            "unexpected tunneled request: {tunneled}"
        );
    }

    /// A minimal SOCKS5 server: one handshake, one CONNECT, then the
    /// tunneled HTTP request answered directly, mirroring
    /// `ConnectProxyServer` with the SOCKS5 greeting in front.
    struct Socks5Server {
        port: u16,
        handle: std::thread::JoinHandle<Option<(String, String)>>,
    }

    impl Socks5Server {
        fn serve(body: &'static str) -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind socks server");
            listener.set_nonblocking(true).expect("nonblocking");
            let port = listener.local_addr().expect("local addr").port();
            let handle = crate::env::spawn_thread(move || {
                use std::io::{Read, Write};
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break Some(stream),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if std::time::Instant::now() > deadline {
                                break None;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        Err(_) => break None,
                    }
                }?;
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                // SOCKS5 greeting: VER, NMETHODS, METHODS; no-auth only.
                let mut greeting = [0u8; 2];
                stream.read_exact(&mut greeting).ok()?;
                if greeting[0] != 0x05 {
                    return None;
                }
                let mut methods = vec![0u8; greeting[1] as usize];
                stream.read_exact(&mut methods).ok()?;
                stream.write_all(&[0x05, 0x00]).ok()?;
                // CONNECT request: VER CMD RSV ATYP, then address + port.
                let mut head = [0u8; 4];
                stream.read_exact(&mut head).ok()?;
                if head[0] != 0x05 || head[1] != 0x01 {
                    return None;
                }
                let target = match head[3] {
                    0x01 => {
                        let mut addr = [0u8; 6];
                        stream.read_exact(&mut addr).ok()?;
                        format!(
                            "{}.{}.{}.{}:{}",
                            addr[0],
                            addr[1],
                            addr[2],
                            addr[3],
                            u16::from_be_bytes([addr[4], addr[5]])
                        )
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        stream.read_exact(&mut len).ok()?;
                        let mut domain = vec![0u8; len[0] as usize + 2];
                        stream.read_exact(&mut domain).ok()?;
                        let port = u16::from_be_bytes([
                            domain[len[0] as usize],
                            domain[len[0] as usize + 1],
                        ]);
                        format!(
                            "{}:{}",
                            String::from_utf8_lossy(&domain[..len[0] as usize]),
                            port
                        )
                    }
                    0x04 => {
                        let mut addr = [0u8; 18];
                        stream.read_exact(&mut addr).ok()?;
                        let mut ip = [0u8; 16];
                        ip.copy_from_slice(&addr[..16]);
                        format!(
                            "{}:{}",
                            std::net::Ipv6Addr::from(ip),
                            u16::from_be_bytes([addr[16], addr[17]])
                        )
                    }
                    _ => return None,
                };
                stream
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .ok()?;
                let _ = stream.flush();
                let tunneled = read_request(&mut stream).into_bytes();
                let tunneled = String::from_utf8_lossy(&tunneled).into_owned();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
                Some((target, tunneled))
            });
            Socks5Server { port, handle }
        }

        fn requests(self) -> Option<(String, String)> {
            self.handle.join().ok().flatten()
        }
    }

    #[test]
    fn socks5_proxy_is_used_for_requests() {
        // A SOCKS5 proxy is never silently ignored: without the
        // `socks-proxy` feature ureq falls back to a direct
        // connection (and panics for a manually configured one).
        // The request must tunnel through the SOCKS handshake and
        // come back with the proxy's answer.
        let proxy = Socks5Server::serve("proxied");
        let proxy_url = format!("socks5://127.0.0.1:{}", proxy.port);
        let client = UreqClient::with_auth_and_proxy(
            Timeout::default(),
            None,
            Some(ureq::Proxy::new(&proxy_url).unwrap()),
        )
        .unwrap();
        assert_eq!(client.get("http://127.0.0.1:9/test").unwrap(), "proxied");
        let (target, tunneled) = proxy.requests().expect("requests reached the proxy");
        assert_eq!(target, "127.0.0.1:9");
        assert!(
            tunneled.starts_with("GET /test "),
            "unexpected tunneled request: {tunneled}"
        );
    }

    /// A minimal SOCKS4 server: one handshake, one CONNECT, then the
    /// tunneled HTTP request answered directly, mirroring
    /// `Socks5Server` with the SOCKS4 greeting in front.
    struct Socks4Server {
        port: u16,
        handle: std::thread::JoinHandle<Option<(String, String)>>,
    }

    impl Socks4Server {
        fn serve(body: &'static str) -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind socks4 server");
            listener.set_nonblocking(true).expect("nonblocking");
            let port = listener.local_addr().expect("local addr").port();
            let handle = crate::env::spawn_thread(move || {
                use std::io::{Read, Write};
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break Some(stream),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if std::time::Instant::now() > deadline {
                                break None;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        Err(_) => break None,
                    }
                }?;
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                // SOCKS4 CONNECT: VER CMD DSTPORT DSTIP USERID NUL.
                let mut head = [0u8; 8];
                stream.read_exact(&mut head).ok()?;
                if head[0] != 0x04 || head[1] != 0x01 {
                    return None;
                }
                let target = format!(
                    "{}.{}.{}.{}:{}",
                    head[4],
                    head[5],
                    head[6],
                    head[7],
                    u16::from_be_bytes([head[2], head[3]])
                );
                // Read the NUL-terminated USERID.
                let mut userid = [0u8; 1];
                loop {
                    stream.read_exact(&mut userid).ok()?;
                    if userid[0] == 0 {
                        break;
                    }
                }
                // Granted: VN 0x00, CD 0x5A, then DSTPORT DSTIP.
                stream
                    .write_all(&[
                        0x00, 0x5A, head[2], head[3], head[4], head[5], head[6], head[7],
                    ])
                    .ok()?;
                let _ = stream.flush();
                let tunneled = read_request(&mut stream).into_bytes();
                let tunneled = String::from_utf8_lossy(&tunneled).into_owned();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
                Some((target, tunneled))
            });
            Socks4Server { port, handle }
        }

        fn requests(self) -> Option<(String, String)> {
            self.handle.join().ok().flatten()
        }
    }

    #[test]
    fn socks4_proxy_is_used_for_requests() {
        // SOCKS4 is honoured like SOCKS5: the request must go
        // through the SOCKS4 handshake and come back with the
        // proxy's answer.
        let proxy = Socks4Server::serve("proxied");
        let proxy_url = format!("socks4://127.0.0.1:{}", proxy.port);
        let client = UreqClient::with_auth_and_proxy(
            Timeout::default(),
            None,
            Some(ureq::Proxy::new(&proxy_url).unwrap()),
        )
        .unwrap();
        assert_eq!(client.get("http://127.0.0.1:9/test").unwrap(), "proxied");
        let (target, tunneled) = proxy.requests().expect("requests reached the proxy");
        assert_eq!(target, "127.0.0.1:9");
        assert!(
            tunneled.starts_with("GET /test "),
            "unexpected tunneled request: {tunneled}"
        );
    }

    #[test]
    fn socks5h_proxy_sends_domain_targets() {
        // A domain target reaches the SOCKS server as ATYP 0x03
        // with the domain. Plain SOCKS5 resolves locally first, so
        // the domain form is exercised through SOCKS5h (remote DNS).
        let proxy = Socks5Server::serve("proxied");
        let proxy_url = format!("socks5h://127.0.0.1:{}", proxy.port);
        let client = UreqClient::with_auth_and_proxy(
            Timeout::default(),
            None,
            Some(ureq::Proxy::new(&proxy_url).unwrap()),
        )
        .unwrap();
        assert_eq!(client.get("http://example.com/test").unwrap(), "proxied");
        let (target, tunneled) = proxy.requests().expect("requests reached the proxy");
        assert_eq!(target, "example.com:80");
        assert!(
            tunneled.starts_with("GET /test "),
            "unexpected tunneled request: {tunneled}"
        );
    }

    #[test]
    fn socks5_proxy_sends_ipv6_targets() {
        // An IPv6 literal target reaches the SOCKS5 server as ATYP
        // 0x04 with the address, not a mapped IPv4 address.
        let proxy = Socks5Server::serve("proxied");
        let proxy_url = format!("socks5://127.0.0.1:{}", proxy.port);
        let client = UreqClient::with_auth_and_proxy(
            Timeout::default(),
            None,
            Some(ureq::Proxy::new(&proxy_url).unwrap()),
        )
        .unwrap();
        assert_eq!(client.get("http://[::1]:9/test").unwrap(), "proxied");
        let (target, tunneled) = proxy.requests().expect("requests reached the proxy");
        assert_eq!(target, "::1:9");
        assert!(
            tunneled.starts_with("GET /test "),
            "unexpected tunneled request: {tunneled}"
        );
    }

    /// Helper run only as a subprocess by
    /// `proxy_env_precedence_and_malformed_in_subprocess`: it reads
    /// the case from `GEectl_PROXY_ENV_CASE` and asserts what the
    /// default client picks up. Run directly it does nothing, so a
    /// plain `cargo test` run never mutates the process
    /// environment.
    #[test]
    fn proxy_env_subprocess_helper() {
        let Ok(case) = crate::env::var("GEectl_PROXY_ENV_CASE") else {
            return;
        };
        let client = UreqClient::new(Timeout::default()).unwrap();
        let proxy = client.agent.config().proxy();
        match case.as_str() {
            "all-beats-https" => {
                let expected = ureq::Proxy::new("http://127.0.0.1:9").unwrap();
                assert_eq!(proxy.map(|p| p.uri()), Some(expected.uri()));
            }
            "malformed-skipped" => {
                let expected = ureq::Proxy::new("http://127.0.0.1:10").unwrap();
                assert_eq!(proxy.map(|p| p.uri()), Some(expected.uri()));
            }
            "malformed-only" => {
                assert!(proxy.is_none());
            }
            "lowercase-only" => {
                let expected = ureq::Proxy::new("http://127.0.0.1:11").unwrap();
                assert_eq!(proxy.map(|p| p.uri()), Some(expected.uri()));
            }
            "http-only" => {
                let expected = ureq::Proxy::new("http://127.0.0.1:12").unwrap();
                assert_eq!(proxy.map(|p| p.uri()), Some(expected.uri()));
            }
            "all-lower-beats-https" => {
                let expected = ureq::Proxy::new("http://127.0.0.1:9").unwrap();
                assert_eq!(proxy.map(|p| p.uri()), Some(expected.uri()));
            }
            "no-proxy-bypasses-via-env" => {
                // `NO_PROXY` from the environment must exempt the
                // loopback target from a dead proxy: the request
                // goes direct and succeeds.
                let server = LoopbackServer::serve("hello");
                assert_eq!(client.get(&server.url()).unwrap(), "hello");
                assert!(server.request().is_some());
            }
            _ => panic!("unknown proxy env case: {case}"),
        }
    }

    #[test]
    fn proxy_env_precedence_and_malformed_in_subprocess() {
        // The pinned cases run in-process (see
        // `default_client_reflects_proxy_env`); each case here
        // runs the helper above in a fresh process with a
        // controlled process environment, so the production
        // read is exercised end to end.
        let exe = std::env::current_exe().expect("current test binary");
        let cases: &[(&str, &[(&str, &str)])] = &[
            (
                "all-beats-https",
                &[
                    ("ALL_PROXY", "http://127.0.0.1:9"),
                    ("HTTPS_PROXY", "http://127.0.0.1:10"),
                ],
            ),
            (
                "malformed-skipped",
                &[
                    ("ALL_PROXY", "http://[::1"),
                    ("HTTPS_PROXY", "http://127.0.0.1:10"),
                ],
            ),
            ("malformed-only", &[("ALL_PROXY", "http://[::1")]),
            ("lowercase-only", &[("http_proxy", "http://127.0.0.1:11")]),
            ("http-only", &[("HTTP_PROXY", "http://127.0.0.1:12")]),
            (
                "all-lower-beats-https",
                &[
                    ("all_proxy", "http://127.0.0.1:9"),
                    ("HTTPS_PROXY", "http://127.0.0.1:10"),
                ],
            ),
            (
                "no-proxy-bypasses-via-env",
                &[
                    ("ALL_PROXY", "http://127.0.0.1:9"),
                    ("NO_PROXY", "127.0.0.1"),
                ],
            ),
        ];
        for (case, vars) in cases {
            let mut cmd = crate::env::command(&exe);
            cmd.arg("http::tests::proxy_env_subprocess_helper")
                .arg("--exact")
                .arg("--nocapture")
                .env("GEectl_PROXY_ENV_CASE", case);
            for name in [
                "ALL_PROXY",
                "all_proxy",
                "HTTPS_PROXY",
                "https_proxy",
                "HTTP_PROXY",
                "http_proxy",
                "NO_PROXY",
                "no_proxy",
            ] {
                cmd.env_remove(name);
            }
            for (name, value) in *vars {
                cmd.env(name, value);
            }
            let out = cmd.output().expect("spawn helper");
            assert!(
                out.status.success(),
                "proxy env case {case} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
