//! One bounded HTTP GET, shared by the source-URL
//! downloaders: the byte bound, the redirect policy, the
//! egress judgement and the failure classification have
//! one definition here, so geectl's in-process downloader
//! and freshcrab's gate downloader cannot drift apart.
//!
//! Ownership split: this leaf owns one fetch — deadline,
//! byte cap, manual redirects judged hop by hop, identity
//! encoding, md5 of the decoded bytes. The consumer owns
//! everything around it: aggregate bounds over many URLs,
//! retry policy, error-body diagnosis, and auth. There is
//! deliberately no auth or header-bag input: the only
//! headers sent are `Accept-Encoding: identity` and the
//! caller's `User-Agent`, redirect auth forwarding is off,
//! and a consumer's credentials cannot leak into a fetch
//! of a spec-named URL through this seam. Userinfo inside
//! the URL itself is the caller's URL, judged for egress
//! like any other part of it; a redirect carries it only
//! where the `Location` (or a relative join on the same
//! authority) carries it.
//!
//! Egress is the caller's policy choice, made explicit:
//! [`BoundedGetEgress::PublicOnly`] for a daemon fetching
//! spec-named URLs (literal internal hosts and internal
//! naming refused, a public name resolved here and the
//! whole answer refused when any address is internal,
//! connection only to the judged addresses on every hop,
//! no environment proxy, resolution failure fails
//! closed), and [`BoundedGetEgress::Unrestricted`] for a
//! local CLI fetching what its user named, where an
//! internal mirror and the environment proxy are
//! legitimate. The bound, redirect and classification
//! semantics are the same under both; only the egress
//! judgement differs, and neither weakens the other.
//!
//! Error bodies are never read: classification is by
//! status and transport kind alone, so an error answer
//! cannot grow the caller or smuggle a diagnosis past a
//! cap. A 429 classifies as rate-limited carrying its
//! `Retry-After` signal whole — absent, a named wait
//! saturated at a week, or present but unusable — so a
//! caller never retries sooner than the server asked by
//! reading an unreadable header as no header; the richer
//! rate-limit signals of an authenticated API client
//! (corroborated 403s, body phrases) stay with that
//! client, not this leaf.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// What a 429's `Retry-After` header says, the same
/// tri-state the rest of geectl carries: absent, a named
/// wait, or present but unusable. Re-exported so a
/// consumer of this leaf names the field type from here.
pub use crate::error::RetryAfterSignal;

/// Where a bounded GET may connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedGetEgress {
    /// Public destinations only, judged here: internal
    /// literals and naming refused, the whole DNS answer
    /// refused when any address is internal, connection
    /// pinned to the judged addresses, no proxy.
    PublicOnly,
    /// No egress judgement: the caller named the
    /// destination for itself. The environment proxy is
    /// honoured only when `proxy_from_env` says so.
    Unrestricted {
        /// Read the proxy from the environment (the same
        /// variables and `NO_PROXY` handling as the rest
        /// of geectl) instead of connecting directly.
        proxy_from_env: bool,
    },
}

/// The bounds and policy for one bounded GET.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedGetOptions {
    /// The most decoded body bytes accepted; a body past
    /// it reads [`BoundedGetOutcome::TooLarge`], never a
    /// truncated download.
    pub max_bytes: u64,
    /// The one deadline for the whole fetch: redirect
    /// hops and resolution draw it down, never reset it.
    /// A deadline already passed at a hop reads
    /// [`BoundedGetFailure::DeadlineExceeded`], distinct
    /// from a byte-cap refusal even when both read zero
    /// bytes: a timeout is not a size skip.
    pub deadline: Instant,
    /// The most redirects followed (301, 302, 303, 307,
    /// 308 with a `Location`); the next redirect, a
    /// redirect without a usable `Location`, and any
    /// other 3xx read unreachable.
    pub max_redirects: u32,
    /// Where the fetch may connect.
    pub egress: BoundedGetEgress,
    /// The `User-Agent` to send, if the caller names one.
    pub user_agent: Option<String>,
    /// A per-connect timeout inside the deadline, if the
    /// caller wants one; `None` leaves the deadline as
    /// the only connect bound (and, under
    /// [`BoundedGetEgress::Unrestricted`], the resolve
    /// bound follows this value).
    pub connect_timeout: Option<Duration>,
    /// A per-read timeout inside the deadline, if the
    /// caller wants one.
    pub read_timeout: Option<Duration>,
}

/// Why a bounded GET did not download, classified typed
/// so a caller keys on the variant, never error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedGetFailure {
    /// The URL did not parse, or its scheme is not
    /// http(s): the leaf speaks http(s) only, first hop
    /// and every redirect.
    InvalidUrl,
    /// Public-only egress refused the destination: an
    /// internal literal or name, or a DNS answer carrying
    /// an internal address.
    EgressRefused,
    /// The server answered a non-200, non-429 status.
    HttpStatus(u16),
    /// The server answered 429; `retry_after` is what its
    /// `Retry-After` header said.
    RateLimited {
        /// The full signal, delta-seconds form only:
        /// [`RetryAfterSignal::Absent`] when no field is
        /// present, [`RetryAfterSignal::Wait`] with the
        /// longest wait repeated or comma-combined fields
        /// name, saturated at a week so caller arithmetic
        /// cannot overflow on it, and
        /// [`RetryAfterSignal::Unusable`] when a field is
        /// present but unreadable (the HTTP-date form,
        /// malformed, or beside a usable field) — its
        /// unread wait could exceed any named one, so it
        /// is never collapsed to absent and a caller must
        /// not retry on blind backoff against it.
        retry_after: RetryAfterSignal,
    },
    /// A redirect could not be followed: past the
    /// redirect bound, no usable `Location`, or a 3xx
    /// that is not a followable redirect.
    InvalidRedirect,
    /// A content encoding other than identity (or a
    /// single `gzip`/`x-gzip` coding ureq decodes
    /// transparently) was declared: the bytes would not
    /// be the file bytes. A second coding beside a
    /// leading `gzip`/`x-gzip` refuses too: ureq decodes
    /// one layer and strips every `Content-Encoding`
    /// field, so the declaration is judged from the
    /// recording taken on the wire, not the headers
    /// ureq leaves visible.
    UnsupportedEncoding,
    /// DNS, connect, TLS, protocol or body-read failure,
    /// including a timeout inside a hop.
    Transport,
    /// The fetch deadline was already spent at a hop
    /// (between redirect hops, or before the first):
    /// no request was sent for that hop. Distinct from
    /// [`BoundedGetOutcome::TooLarge`] so a per-URL
    /// caller reports a timeout, not a size-cap skip;
    /// aggregate callers may still group both.
    DeadlineExceeded,
}

/// One bounded GET judged as an outcome, with the bytes
/// actually read under every variant so a caller's
/// aggregate bound counts them whatever happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundedGetOutcome {
    /// The download completed within the byte cap: the
    /// decoded bytes' md5 hex digest and byte count.
    Downloaded {
        /// Md5 hex digest of the decoded bytes.
        md5: String,
        /// Decoded byte count.
        size: u64,
        /// Bytes read (the decoded count).
        bytes_read: u64,
    },
    /// The body passed the byte cap (declared length or
    /// counted read). Deadline exhaustion is
    /// [`BoundedGetFailure::DeadlineExceeded`], never
    /// this variant.
    TooLarge {
        /// Bytes read before the cap refused.
        bytes_read: u64,
    },
    /// The fetch failed; see [`BoundedGetFailure`].
    Unreachable {
        /// Bytes read before the failure.
        bytes_read: u64,
        /// The typed classification.
        failure: BoundedGetFailure,
    },
}

fn unreachable(failure: BoundedGetFailure) -> BoundedGetOutcome {
    BoundedGetOutcome::Unreachable {
        bytes_read: 0,
        failure,
    }
}

/// Judge one hop's URL under the egress policy, before any
/// connection: `Some(failure)` refuses the hop. The first
/// hop and every redirect target pass this same judgement,
/// so a public URL redirecting inward refuses exactly as
/// an internal first hop does.
fn judge_hop(url: &str, egress: BoundedGetEgress) -> Option<BoundedGetFailure> {
    match egress {
        BoundedGetEgress::PublicOnly => {
            if host_is_internal(url) {
                // A non-http(s) scheme or unparsable URL
                // refuses here too; classify it as the
                // invalid URL it is, not egress.
                Some(if url_is_http(url) {
                    BoundedGetFailure::EgressRefused
                } else {
                    BoundedGetFailure::InvalidUrl
                })
            } else {
                None
            }
        }
        BoundedGetEgress::Unrestricted { .. } => {
            if url_is_http(url) {
                None
            } else {
                Some(BoundedGetFailure::InvalidUrl)
            }
        }
    }
}

/// The next hop a redirect names, judged before it is
/// followed: past the redirect bound or an unjoinable
/// `Location` is an invalid redirect, and the target
/// passes [`judge_hop`] under the same egress policy as
/// the first hop, so its refusal classifies the same way.
fn redirect_target(
    current: &str,
    location: &str,
    redirects: u32,
    options: &BoundedGetOptions,
) -> Result<String, BoundedGetFailure> {
    if redirects >= options.max_redirects {
        return Err(BoundedGetFailure::InvalidRedirect);
    }
    let next = url::Url::parse(current)
        .and_then(|base| base.join(location))
        .map_err(|_| BoundedGetFailure::InvalidRedirect)?;
    let next = next.to_string();
    match judge_hop(&next, options.egress) {
        Some(failure) => Err(failure),
        None => Ok(next),
    }
}

/// The sentinel payload the judged resolver wraps its
/// refusal in. Classification downcasts for this marker,
/// never the io error kind: an OS `PermissionDenied`
/// (a firewall `EACCES` on connect, a resolver spawn
/// refused) is a transport failure, not an egress
/// judgement, and only this marker proves the refusal
/// was ours.
#[derive(Debug)]
struct EgressRefusal(String);

impl std::fmt::Display for EgressRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EgressRefusal {}

/// The io error carrying an [`EgressRefusal`] marker. The
/// kind stays `PermissionDenied` for any reader of the
/// resolver error itself; classification keys on the
/// marker payload alone.
fn egress_refusal_error(reason: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, EgressRefusal(reason))
}

/// Whether an io error carries the [`EgressRefusal`]
/// marker, through any io wrapping ureq adds around the
/// resolver's error.
fn is_egress_refusal(err: &std::io::Error) -> bool {
    let Some(payload) = err.get_ref() else {
        return false;
    };
    if payload.downcast_ref::<EgressRefusal>().is_some() {
        return true;
    }
    if let Some(inner) = payload.downcast_ref::<std::io::Error>() {
        return is_egress_refusal(inner);
    }
    let mut source = std::error::Error::source(payload);
    while let Some(err) = source {
        if err.downcast_ref::<EgressRefusal>().is_some() {
            return true;
        }
        source = err.source();
    }
    false
}

/// Classify a failed call: the judged resolver's marked
/// refusal is egress, everything else — DNS, connect
/// (an OS `PermissionDenied` included), TLS, protocol —
/// is transport.
fn classify_call_error(err: &ureq::Error) -> BoundedGetFailure {
    match err {
        ureq::Error::Io(io) if is_egress_refusal(io) => BoundedGetFailure::EgressRefused,
        _ => BoundedGetFailure::Transport,
    }
}

/// Whether the declared content coding refuses the download:
/// the wire recording decides when it landed, because ureq
/// strips every `Content-Encoding` field after decoding a
/// leading gzip and a second coding beside it is invisible
/// in the visible headers. A missing recording proves
/// nothing from absence — the stripped fields of a decoded
/// multi-coding response look exactly like an unencoded
/// response — so only an explicit identity declaration in
/// every visible field passes; absent fields and any other
/// coding refuse.
fn unsupported_encoding(
    recorded: Option<&crate::http_recording::OriginalCoding>,
    headers: &ureq::http::HeaderMap,
) -> bool {
    match recorded {
        Some(coding) => !coding.is_identity_or_single_gzip(),
        None => {
            headers.get(ureq::http::header::CONTENT_ENCODING).is_none()
                || headers
                    .get_all(ureq::http::header::CONTENT_ENCODING)
                    .iter()
                    .any(|value| {
                        value.to_str().map_or(true, |encoding| {
                            !encoding.trim().eq_ignore_ascii_case("identity")
                        })
                    })
        }
    }
}

/// A reader that copies every byte it yields into
/// `kept`, so a bytes fetch keeps exactly what the md5
/// judged.
struct TeeReader<'a, R> {
    inner: R,
    kept: &'a mut Vec<u8>,
}

impl<R: std::io::Read> std::io::Read for TeeReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buf)?;
        self.kept.extend_from_slice(&buf[..read]);
        Ok(read)
    }
}

/// Fetch `url` once under `options`, judging the result
/// as a [`BoundedGetOutcome`]. Redirects follow by hand
/// so every hop passes the same scheme and egress
/// judgement as the first; identity encoding is
/// requested, a single `gzip`/`x-gzip` content encoding
/// (case-insensitive) is decoded by ureq to the file
/// bytes the md5 judges (the cap counts decoded bytes),
/// and any other declared content encoding — a second
/// coding beside a leading gzip included, judged from
/// the wire recording ureq's header stripping cannot
/// hide — is unreachable. The mechanism itself never
/// errors: every failure is an outcome.
pub fn fetch_md5(url: &str, options: &BoundedGetOptions) -> BoundedGetOutcome {
    fetch(url, options, false).0
}

/// Why a bytes fetch did not download: the byte cap, or
/// the typed failure the md5 form reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedGetBytesError {
    /// The body passed the byte cap.
    TooLarge,
    /// The fetch failed; see [`BoundedGetFailure`].
    Failure(BoundedGetFailure),
}

/// Fetch `url` once under `options`, keeping the decoded
/// bytes: the same bound, redirect and egress judgement
/// as [`fetch_md5`], for a caller that verifies and uses
/// the bytes itself.
pub fn fetch_bytes(
    url: &str,
    options: &BoundedGetOptions,
) -> Result<Vec<u8>, BoundedGetBytesError> {
    match fetch(url, options, true) {
        (BoundedGetOutcome::Downloaded { .. }, Some(bytes)) => Ok(bytes),
        (BoundedGetOutcome::TooLarge { .. }, _) => Err(BoundedGetBytesError::TooLarge),
        (BoundedGetOutcome::Unreachable { failure, .. }, _) => {
            Err(BoundedGetBytesError::Failure(failure))
        }
        (BoundedGetOutcome::Downloaded { .. }, None) => {
            Err(BoundedGetBytesError::Failure(BoundedGetFailure::Transport))
        }
    }
}

fn fetch(
    url: &str,
    options: &BoundedGetOptions,
    keep_bytes: bool,
) -> (BoundedGetOutcome, Option<Vec<u8>>) {
    let proxy = match options.egress {
        BoundedGetEgress::PublicOnly => None,
        BoundedGetEgress::Unrestricted { proxy_from_env } => {
            if proxy_from_env {
                crate::http::proxy_from_env()
            } else {
                None
            }
        }
    };
    let mut current = url.to_string();
    let mut redirects = 0u32;
    loop {
        if let Some(failure) = judge_hop(&current, options.egress) {
            return (unreachable(failure), None);
        }
        // The agent is rebuilt per hop from the one
        // deadline: a redirect chain cannot reset the
        // time bound hop by hop.
        let remaining = options.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return (unreachable(BoundedGetFailure::DeadlineExceeded), None);
        }
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(remaining))
            .timeout_connect(options.connect_timeout)
            .timeout_per_read(options.read_timeout)
            .timeout_resolve(options.connect_timeout)
            .max_redirects(0)
            .http_status_as_error(false)
            // Never forward an Authorization header on a
            // redirect; this leaf sets none, and the bound
            // stays explicit against a ureq default change.
            .redirect_auth_headers(ureq::config::RedirectAuthHeaders::Never)
            // Public-only egress takes no proxy: a proxy
            // would resolve the target itself, past the
            // judged resolver below. Unrestricted takes
            // the caller's environment proxy, read once
            // above for the whole fetch.
            .proxy(proxy.clone())
            // No pooling: the agent serves one hop, and the
            // recording transport below then sees exactly
            // one response head, so the recorded coding
            // belongs to this hop alone.
            .max_idle_connections(0)
            .max_idle_connections_per_host(0)
            .build();
        // Record the origin's `Content-Encoding` on the
        // wire: when ureq decodes a leading gzip it strips
        // every encoding field, so a second coding beside
        // it is invisible in the response headers and only
        // the recording can refuse it.
        let recorded_coding: std::sync::Arc<
            std::sync::Mutex<Option<crate::http_recording::OriginalCoding>>,
        > = std::sync::Arc::new(std::sync::Mutex::new(None));
        let connector = crate::http_recording::RecordingConnector::new(
            ureq::unversioned::transport::DefaultConnector::default(),
            std::sync::Arc::clone(&recorded_coding),
            config.input_buffer_size(),
            config.output_buffer_size(),
        );
        let agent = match options.egress {
            BoundedGetEgress::PublicOnly => ureq::Agent::with_parts(
                config,
                connector,
                PublicOnlyResolver {
                    deadline: options.deadline,
                },
            ),
            BoundedGetEgress::Unrestricted { .. } => ureq::Agent::with_parts(
                config,
                connector,
                ureq::unversioned::resolver::DefaultResolver::default(),
            ),
        };
        let mut request = agent.get(&current).header("Accept-Encoding", "identity");
        if let Some(user_agent) = &options.user_agent {
            request = request.header("User-Agent", user_agent);
        }
        let response = match request.call() {
            Ok(response) => response,
            Err(err) => return (unreachable(classify_call_error(&err)), None),
        };
        let status = response.status();
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            let Some(location) = response
                .headers()
                .get(ureq::http::header::LOCATION)
                .and_then(|value| value.to_str().ok())
            else {
                return (unreachable(BoundedGetFailure::InvalidRedirect), None);
            };
            match redirect_target(&current, location, redirects, options) {
                Ok(next) => {
                    redirects += 1;
                    current = next;
                    continue;
                }
                Err(failure) => return (unreachable(failure), None),
            }
        }
        if status.is_redirection() {
            return (unreachable(BoundedGetFailure::InvalidRedirect), None);
        }
        if status == ureq::http::StatusCode::TOO_MANY_REQUESTS {
            return (
                unreachable(BoundedGetFailure::RateLimited {
                    retry_after: crate::http::parse_retry_after(response.headers()),
                }),
                None,
            );
        }
        if status != ureq::http::StatusCode::OK {
            return (
                unreachable(BoundedGetFailure::HttpStatus(status.as_u16())),
                None,
            );
        }
        // Judge the declared coding from the wire
        // recording when it landed: ureq strips every
        // `Content-Encoding` field after decoding a
        // leading gzip, hiding a second coding from the
        // headers below. A missing recording (a head the
        // recorder could not parse but ureq could) passes
        // only on an explicit identity declaration: absent
        // fields prove nothing once decoding may have
        // stripped them.
        let recorded = crate::http_recording::lock_coding_slot(&recorded_coding).clone();
        if unsupported_encoding(recorded.as_ref(), response.headers()) {
            return (unreachable(BoundedGetFailure::UnsupportedEncoding), None);
        }
        let body = response.into_body();
        if body
            .content_length()
            .is_some_and(|len| len > options.max_bytes)
        {
            return (BoundedGetOutcome::TooLarge { bytes_read: 0 }, None);
        }
        // A counting reader: bytes read before a mid-body
        // error still count toward the caller's aggregate.
        struct CountingReader<R> {
            inner: R,
            count: u64,
        }
        impl<R: std::io::Read> std::io::Read for CountingReader<R> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let read = self.inner.read(buf)?;
                self.count += read as u64;
                Ok(read)
            }
        }
        let mut reader = CountingReader {
            inner: std::io::Read::take(body.into_reader(), options.max_bytes.saturating_add(1)),
            count: 0,
        };
        let mut digest = md5::Context::new();
        let mut kept: Vec<u8> = Vec::new();
        let copied = if keep_bytes {
            let mut tee = TeeReader {
                inner: &mut reader,
                kept: &mut kept,
            };
            std::io::copy(&mut tee, &mut digest)
        } else {
            std::io::copy(&mut reader, &mut digest)
        };
        return match copied {
            Ok(size) if size > options.max_bytes => (
                BoundedGetOutcome::TooLarge {
                    bytes_read: reader.count,
                },
                None,
            ),
            Ok(size) => (
                BoundedGetOutcome::Downloaded {
                    md5: format!("{:x}", digest.finalize()),
                    size,
                    bytes_read: reader.count,
                },
                keep_bytes.then_some(kept),
            ),
            Err(_) => (
                BoundedGetOutcome::Unreachable {
                    bytes_read: reader.count,
                    failure: BoundedGetFailure::Transport,
                },
                None,
            ),
        };
    }
}

/// Whether `url` parses as http(s) with a host: the only
/// shape this leaf fetches, under either egress policy.
fn url_is_http(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|parsed| {
        matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some()
    })
}

/// Whether a URL host is internal: a non-global IP literal
/// or internal naming. The gate fetches spec-named URLs in
/// the daemon, so a submission naming an internal address
/// is unreachable here, never fetched. This judges the
/// name as spelled; the resolver below judges where a
/// public name actually resolves, and refuses the whole
/// answer when any address is internal. A non-http(s)
/// scheme is refused here too: the downloader speaks
/// http(s) only, on the first hop and every redirect.
fn host_is_internal(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return true;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return true;
    }
    let Some(host) = parsed.host_str() else {
        return true;
    };
    // Every trailing dot strips, and an empty label
    // anywhere refuses: `nas.lan..` must not slip the
    // suffix checks past a resolver that normalizes it.
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.split('.').any(|label| label.is_empty()) {
        return true;
    }
    // An IP literal judges by the special-use tables first:
    // a public IPv6 literal carries no dot and is no
    // single-label name.
    let literal = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    match literal.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => return ipv4_is_internal(ip),
        Ok(std::net::IpAddr::V6(ip)) => return ipv6_is_internal(ip),
        Err(_) => {}
    }
    let lower = host.to_ascii_lowercase();
    // Internal naming: localhost, the special-use and
    // de-facto internal suffixes, and any single-label
    // host, which resolves only through local
    // hosts/search domains.
    lower == "localhost"
        || !lower.contains('.')
        || [
            ".localhost",
            ".local",
            // Every .arpa name is infrastructure naming
            // (home.arpa, resolver.arpa, reverse zones),
            // never a public source host.
            ".arpa",
            ".internal",
            ".localdomain",
            ".test",
            // De-facto internal naming under non-delegated
            // TLDs (router/home/corp defaults). `.home`,
            // `.corp` and `.mail` are the undelegated
            // name-collision strings: no public host ends in
            // them, and internal naming under them is common.
            ".lan",
            ".home",
            ".corp",
            ".intranet",
            ".private",
            ".mail",
            ".domain",
            ".belkin",
            ".ip",
            ".fritz.box",
            ".example",
            ".invalid",
            ".onion",
            ".alt",
        ]
        .iter()
        .any(|suffix| lower.ends_with(suffix) || lower == suffix.trim_start_matches('.'))
}

/// The IPv4 prefixes a source download may not come from,
/// as (network, prefix length): the IANA special-use
/// registry entries that are not globally reachable, plus
/// multicast and reserved space:
/// this-host, private, CGNAT, loopback, link-local, IETF
/// protocol assignments, TEST-NET-1/2/3, benchmarking,
/// multicast, reserved, broadcast, and the deprecated 6to4
/// relay address. Globally reachable registry entries
/// (AS112, AMT, direct-delegation) stay fetchable, as do
/// the two globally reachable anycasts inside
/// `192.0.0.0/24` below; the terminated `192.88.99.0/24`
/// relay space around the blocked relay address is
/// ordinary public space again.
const IPV4_SPECIAL_USE: &[(u32, u32)] = &[
    (0x0000_0000, 8),  // 0.0.0.0/8 this-host
    (0x0a00_0000, 8),  // 10.0.0.0/8 private
    (0x6440_0000, 10), // 100.64.0.0/10 CGNAT
    (0x7f00_0000, 8),  // 127.0.0.0/8 loopback
    (0xa9fe_0000, 16), // 169.254.0.0/16 link-local
    (0xac10_0000, 12), // 172.16.0.0/12 private
    (0xc000_0000, 24), // 192.0.0.0/24 IETF special registry
    (0xc000_0200, 24), // 192.0.2.0/24 TEST-NET-1
    (0xc0a8_0000, 16), // 192.168.0.0/16 private
    (0xc612_0000, 15), // 198.18.0.0/15 benchmarking
    (0xc633_6400, 24), // 198.51.100.0/24 TEST-NET-2
    (0xcb00_7100, 24), // 203.0.113.0/24 TEST-NET-3
    (0xc058_6302, 32), // 192.88.99.2/32 6to4 relay (deprecated)
    (0xe000_0000, 4),  // 224.0.0.0/4 multicast
    (0xf000_0000, 4),  // 240.0.0.0/4 reserved + broadcast
];

/// Globally reachable anycasts inside a blocked IPv4
/// prefix: PCP anycast and TURN anycast in `192.0.0.0/24`.
const IPV4_FETCHABLE_EXCEPTIONS: &[(u32, u32)] = &[(0xc000_0009, 32), (0xc000_000a, 32)];

fn ipv4_is_internal(ip: std::net::Ipv4Addr) -> bool {
    let bits = u32::from(ip);
    let matches = |table: &[(u32, u32)]| {
        table
            .iter()
            .any(|(network, len)| bits >> (32 - len) == network >> (32 - len))
    };
    matches(IPV4_SPECIAL_USE) && !matches(IPV4_FETCHABLE_EXCEPTIONS)
}

/// The IPv6 prefixes a source download may not come from,
/// as (network, prefix length): unspecified/loopback,
/// NAT64 (both — embedding an IPv4 address, blocked
/// whatever the registry reachability flag says), discard
/// (both), the IETF protocol-assignments block (Teredo,
/// benchmarking, ORCHIDv2 and DET identifier space, and
/// the unallocated remainder), documentation (both), 6to4,
/// SRv6 SIDs, unique-local, link-local, site-local,
/// multicast. Globally reachable anycast/service entries
/// (AMT, AS112, direct-delegation AS112) stay fetchable,
/// as do the anycasts inside the protocol-assignments
/// block below.
/// An IPv4-mapped/compatible address judges as the IPv4
/// address it carries, before this table.
const IPV6_SPECIAL_USE: &[(u128, u32)] = &[
    (0x0000_0000_0000_0000_0000_0000_0000_0000, 128), // ::/128 unspecified
    (0x0000_0000_0000_0000_0000_0000_0000_0001, 128), // ::1/128 loopback
    (0x0064_ff9b_0000_0000_0000_0000_0000_0000, 96),  // 64:ff9b::/96 NAT64
    (0x0064_ff9b_0001_0000_0000_0000_0000_0000, 48),  // 64:ff9b:1::/48 local NAT64
    (0x0000_0000_0000_0000_ffff_0000_0000_0000, 96),  // ::ffff:0:0:0/96 IPv4-translated
    (0x0100_0000_0000_0000_0000_0000_0000_0000, 64),  // 100::/64 discard
    (0x0100_0000_0000_0001_0000_0000_0000_0000, 64),  // 100:0:0:1::/64 dummy
    (0x2001_0000_0000_0000_0000_0000_0000_0000, 23),  // 2001::/23 IETF protocol assignments
    (0x2001_0db8_0000_0000_0000_0000_0000_0000, 32),  // 2001:db8::/32 documentation
    (0x2002_0000_0000_0000_0000_0000_0000_0000, 16),  // 2002::/16 6to4
    (0x3fff_0000_0000_0000_0000_0000_0000_0000, 20),  // 3fff::/20 documentation
    (0x5f00_0000_0000_0000_0000_0000_0000_0000, 16),  // 5f00::/16 SRv6 SIDs
    (0xfc00_0000_0000_0000_0000_0000_0000_0000, 7),   // fc00::/7 unique-local
    (0xfe80_0000_0000_0000_0000_0000_0000_0000, 10),  // fe80::/10 link-local
    (0xfec0_0000_0000_0000_0000_0000_0000_0000, 10),  // fec0::/10 site-local
    (0xff00_0000_0000_0000_0000_0000_0000_0000, 8),   // ff00::/8 multicast
];

/// Globally reachable entries inside the blocked
/// `2001::/23` block: the anycast addresses, AMT, AS112.
const IPV6_FETCHABLE_EXCEPTIONS: &[(u128, u32)] = &[
    (0x2001_0001_0000_0000_0000_0000_0000_0001, 128), // 2001:1::1
    (0x2001_0001_0000_0000_0000_0000_0000_0002, 128), // 2001:1::2
    (0x2001_0001_0000_0000_0000_0000_0000_0003, 128), // 2001:1::3
    (0x2001_0003_0000_0000_0000_0000_0000_0000, 32),  // 2001:3::/32 AMT
    (0x2001_0004_0112_0000_0000_0000_0000_0000, 48),  // 2001:4:112::/48 AS112
];

fn ipv6_is_internal(ip: std::net::Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4() {
        return ipv4_is_internal(mapped);
    }
    // Outside 2000::/3 is reserved space, never a public
    // source host; every fetchable exception sits inside.
    if ip.segments()[0] & 0xe000 != 0x2000 {
        return true;
    }
    let bits = u128::from(ip);
    let matches = |table: &[(u128, u32)]| {
        table
            .iter()
            .any(|(network, len)| bits >> (128 - len) == network >> (128 - len))
    };
    matches(IPV6_SPECIAL_USE) && !matches(IPV6_FETCHABLE_EXCEPTIONS)
}

/// Whether a resolved address is internal, by the same
/// special-use tables a literal host judges by: a name
/// resolving to an address a literal spelling would refuse
/// is refused the same way.
fn ip_is_internal(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => ipv4_is_internal(ip),
        std::net::IpAddr::V6(ip) => ipv6_is_internal(ip),
    }
}

/// Why a DNS answer did not judge public: no address at
/// all is a resolution failure, an internal address in
/// the answer is an egress refusal. The two classify
/// differently, so they never share a refusal shape.
#[derive(Debug, PartialEq, Eq)]
enum ResolvedJudgement {
    /// The host resolved to no address.
    NoAddress,
    /// The answer carried this internal address.
    Internal(std::net::IpAddr),
}

/// Judge one DNS answer for the downloader: an empty answer
/// refuses, and any internal address refuses the whole
/// answer, so a public name cannot smuggle an internal
/// address in beside a public one (the worker egress
/// proxy's rule, enforced here for the daemon itself).
/// The returned addresses, deduplicated, are the only ones
/// the connection may go to; the name is never re-resolved
/// at connect time.
fn judge_resolved_addresses(
    resolved: Vec<std::net::SocketAddr>,
) -> Result<Vec<std::net::SocketAddr>, ResolvedJudgement> {
    if resolved.is_empty() {
        return Err(ResolvedJudgement::NoAddress);
    }
    if let Some(addr) = resolved.iter().find(|addr| ip_is_internal(addr.ip())) {
        return Err(ResolvedJudgement::Internal(addr.ip()));
    }
    let mut addrs: Vec<std::net::SocketAddr> = Vec::new();
    for addr in resolved {
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    Ok(addrs)
}

/// The downloader's resolver: the daemon-side boundary the
/// fetch cannot skip. It resolves the name itself (bounded
/// by the fetch deadline and the process-wide resolver
/// thread cap below), judges the whole
/// answer with [`judge_resolved_addresses`], and hands
/// ureq only the judged addresses, so the connection is
/// pinned to them and a second, inward answer at connect
/// time is never consulted. A literal address judges by
/// the same tables. Every failure — no answer, an internal
/// address in the answer, a resolution error or timeout —
/// fails closed as an unreachable download. Built per hop
/// beside the agent, so a redirect target resolves and
/// judges exactly like the first hop.
#[derive(Debug)]
struct PublicOnlyResolver {
    deadline: std::time::Instant,
}

impl ureq::unversioned::resolver::Resolver for PublicOnlyResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _config: &ureq::config::Config,
        _timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let authority = uri.authority().ok_or(ureq::Error::HostNotFound)?;
        let port = authority
            .port_u16()
            .or_else(|| match uri.scheme_str() {
                Some("http") => Some(80),
                Some("https") => Some(443),
                _ => None,
            })
            .ok_or(ureq::Error::HostNotFound)?;
        let host = authority.host();
        let literal = host
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(host);
        let resolved = if let Ok(ip) = literal.parse::<std::net::IpAddr>() {
            vec![std::net::SocketAddr::new(ip, port)]
        } else {
            let host = host.to_string();
            resolve_bounded(&format!("{host}:{port}"), self.deadline, move || {
                std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
                    .map(|addrs| addrs.collect::<Vec<_>>())
            })
            .map_err(ureq::Error::Io)?
        };
        let judged = judge_resolved_addresses(resolved).map_err(|judgement| match judgement {
            // An empty answer is a resolution failure,
            // not an egress judgement.
            ResolvedJudgement::NoAddress => ureq::Error::HostNotFound,
            ResolvedJudgement::Internal(ip) => ureq::Error::Io(egress_refusal_error(format!(
                "the host resolved to internal address {ip}; refusing the whole answer"
            ))),
        })?;
        let mut addrs = self.empty();
        for addr in judged {
            // The whole answer judged above; past ureq's
            // address cap the extra judged addresses drop.
            let _ = addrs.try_push(addr);
        }
        Ok(addrs)
    }
}

/// The most resolver threads (including abandoned ones
/// still inside getaddrinfo) this process carries for
/// public-only fetches at once. Resolution runs on a
/// detached thread bounded by the fetch deadline: a hung
/// resolver fails the fetch closed at its deadline even
/// though the thread may linger, and past this cap
/// resolution fails closed immediately instead of
/// spawning, so a hung resolver churned by retries
/// cannot grow threads without bound. The cap is
/// process-wide, so a hung resolver can deny public-only
/// resolution to other fetches until its threads return;
/// that denial is the accepted trade-off for bounding
/// the leak, sized so healthy slow DNS never reaches it.
const MAX_RESOLVER_THREADS: usize = 256;

/// How often a bounded resolve wait re-checks the deadline.
const RESOLVE_POLL: Duration = Duration::from_millis(100);

static RESOLVER_THREADS: AtomicUsize = AtomicUsize::new(0);

/// One counted resolver thread: the count drops only when
/// the resolver actually returns, so an abandoned thread
/// keeps counting against the cap while it lingers.
struct ResolverThreadGuard;

impl Drop for ResolverThreadGuard {
    fn drop(&mut self) {
        RESOLVER_THREADS.fetch_sub(1, Ordering::SeqCst);
    }
}

fn claim_resolver_thread(cap: usize) -> Option<ResolverThreadGuard> {
    let mut current = RESOLVER_THREADS.load(Ordering::SeqCst);
    loop {
        if current >= cap {
            return None;
        }
        match RESOLVER_THREADS.compare_exchange_weak(
            current,
            current + 1,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return Some(ResolverThreadGuard),
            Err(actual) => current = actual,
        }
    }
}

/// Run `resolve` on a detached, counted thread and wait
/// for its answer only until `deadline`. A timeout, a
/// full resolver-thread cap, a failed spawn and a
/// panicking resolver all fail closed; an answer arriving
/// after the deadline is refused at delivery instead of
/// handed over late. The resolver's own error passes
/// through with its kind intact.
fn resolve_bounded<T, F>(what: &str, deadline: Instant, resolve: F) -> std::io::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> std::io::Result<T> + Send + 'static,
{
    resolve_bounded_with_cap(what, deadline, MAX_RESOLVER_THREADS, resolve)
}

fn resolve_bounded_with_cap<T, F>(
    what: &str,
    deadline: Instant,
    cap: usize,
    resolve: F,
) -> std::io::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> std::io::Result<T> + Send + 'static,
{
    let what = format!("resolving {what}");
    let timed_out = |what: &str| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("{what} exceeded its time bound"),
        )
    };
    if Instant::now() >= deadline {
        return Err(timed_out(&what));
    }
    let Some(guard) = claim_resolver_thread(cap) else {
        if Instant::now() >= deadline {
            return Err(timed_out(&what));
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::ResourceBusy,
            format!("{what} refused: too many resolver threads are already outstanding"),
        ));
    };
    let (sender, receiver) = std::sync::mpsc::channel();
    let spawned = crate::env::spawn_with_builder(
        std::thread::Builder::new().name("bounded-resolve".to_string()),
        move || {
            let _guard = guard;
            // The receiver may already be gone (timeout):
            // the answer is dropped, never delivered late.
            let _ = sender.send(resolve());
        },
    );
    if let Err(err) = spawned {
        if Instant::now() >= deadline {
            return Err(timed_out(&what));
        }
        return Err(std::io::Error::new(
            err.kind(),
            format!("{what} refused: cannot spawn a resolver thread: {err}"),
        ));
    }
    loop {
        let wait = deadline
            .saturating_duration_since(Instant::now())
            .min(RESOLVE_POLL);
        if wait.is_zero() {
            return Err(timed_out(&what));
        }
        match receiver.recv_timeout(wait) {
            Ok(answer) => {
                if Instant::now() >= deadline {
                    return Err(timed_out(&what));
                }
                return answer;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                if Instant::now() >= deadline {
                    return Err(timed_out(&what));
                }
                return Err(std::io::Error::other(format!(
                    "{what} failed: the resolver thread died"
                )));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_url_hosts_are_never_fetched() {
        for url in [
            "http://127.0.0.1/foo.tar.gz",
            "http://10.0.0.5/foo.tar.gz",
            "http://192.168.1.1/foo.tar.gz",
            "http://[::1]/foo.tar.gz",
            "http://localhost/foo.tar.gz",
            "not a url",
        ] {
            assert!(host_is_internal(url), "{url}");
        }
        assert!(!host_is_internal("https://example.org/foo.tar.gz"));
        for url in [
            "http://[::ffff:127.0.0.1]/foo.tar.gz",
            "http://localhost./foo.tar.gz",
            "http://foo.localhost/foo.tar.gz",
            "http://100.64.0.1/foo.tar.gz",
            "http://169.254.169.254/latest/meta-data/",
            "http://224.0.0.1/foo.tar.gz",
            "http://255.255.255.255/foo.tar.gz",
            "http://printer.local/foo.tar.gz",
            "http://nas.home.arpa/foo.tar.gz",
            "http://[64:ff9b::a9fe:a9fe]/foo.tar.gz",
            "http://[2002:7f00:1::]/foo.tar.gz",
            "http://[fec0::1]/foo.tar.gz",
            "http://[100::1]/foo.tar.gz",
            "http://nas/foo.tar.gz",
            "http://metadata.google.internal/foo.tar.gz",
            "http://localhost.localdomain/foo.tar.gz",
            "http://[2001::1]/foo.tar.gz",
            "http://[2001:2::1]/foo.tar.gz",
            "http://[2001:20::1]/foo.tar.gz",
            "http://[5f00::1]/foo.tar.gz",
            "http://[3fff::1]/foo.tar.gz",
            "http://foo.test/foo.tar.gz",
            "http://foo.onion/foo.tar.gz",
            "http://home.arpa/foo.tar.gz",
            "http://10.in-addr.arpa/foo.tar.gz",
            "http://nas.lan/foo.tar.gz",
            "http://host.corp/foo.tar.gz",
            "http://host.home/foo.tar.gz",
            "http://host.mail/foo.tar.gz",
            "http://[::ffff:0:127.0.0.1]/foo.tar.gz",
            "http://fritz.box/foo.tar.gz",
            "http://nas.fritz.box/foo.tar.gz",
            "http://speedport.ip/foo.tar.gz",
            "http://nas.lan../foo.tar.gz",
            "http://127.0.0.1../foo.tar.gz",
            "http://[4000::1]/foo.tar.gz",
            "http://[e000::1]/foo.tar.gz",
            "http://192.88.99.2/foo.tar.gz",
            "http://[100:0:0:1::1]/foo.tar.gz",
            "http://[2001:10::1]/foo.tar.gz",
            "http://[2001:30::1]/foo.tar.gz",
        ] {
            assert!(host_is_internal(url), "{url}");
        }
        for url in [
            // The internal suffixes match whole trailing
            // labels only: a public host carrying one as a
            // subdomain label, or merely ending in its
            // letters, stays fetchable.
            "https://host.mail.example.org/foo.tar.gz",
            "https://mail.example.org/foo.tar.gz",
            "https://gmail.com/foo.tar.gz",
            "https://[2606:4700:4700::1111]/foo.tar.gz",
            "http://192.0.0.9/foo.tar.gz",
            "http://192.31.196.1/foo.tar.gz",
            "http://[2001:3::1]/foo.tar.gz",
            "http://[2001:1::1]/foo.tar.gz",
        ] {
            assert!(!host_is_internal(url), "{url}");
        }
    }

    #[test]
    fn resolved_addresses_judge_the_whole_answer() {
        let addr = |text: &str| text.parse::<std::net::SocketAddr>().unwrap();
        // Empty and mixed answers refuse whole.
        assert!(judge_resolved_addresses(Vec::new()).is_err());
        assert!(
            judge_resolved_addresses(vec![addr("93.184.216.34:443"), addr("10.0.0.5:443")])
                .is_err()
        );
        assert!(
            judge_resolved_addresses(vec![addr("[2606:4700:4700::1111]:443"), addr("[::1]:443")])
                .is_err()
        );
        // An all-public answer passes, deduplicated.
        assert_eq!(
            judge_resolved_addresses(vec![
                addr("93.184.216.34:443"),
                addr("93.184.216.34:443"),
                addr("[2606:4700:4700::1111]:443"),
            ])
            .unwrap(),
            vec![
                addr("93.184.216.34:443"),
                addr("[2606:4700:4700::1111]:443")
            ]
        );
    }

    #[test]
    fn public_only_resolver_refuses_internal_literals() {
        use ureq::unversioned::resolver::Resolver as _;
        let resolver = PublicOnlyResolver {
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(5),
        };
        let config = ureq::Agent::config_builder().proxy(None).build();
        let resolve = |uri: &str| {
            resolver.resolve(
                &uri.parse::<ureq::http::Uri>().unwrap(),
                &config,
                ureq::unversioned::transport::NextTimeout::default(),
            )
        };
        // A literal internal destination refuses in the
        // resolver itself, redirect hop or first hop alike.
        assert!(resolve("http://127.0.0.1/foo.tar.gz").is_err());
        assert!(resolve("http://[::1]/foo.tar.gz").is_err());
        assert!(resolve("https://192.168.1.1/foo.tar.gz").is_err());
        // A public literal resolves to exactly itself.
        let addrs = resolve("https://93.184.216.34/foo.tar.gz").unwrap();
        assert_eq!(
            addrs.iter().collect::<Vec<_>>(),
            vec![&"93.184.216.34:443".parse::<std::net::SocketAddr>().unwrap()]
        );
        // Non-http(s) schemes never fetch.
        assert!(host_is_internal("ftp://example.org/foo.tar.gz"));
        assert!(host_is_internal("file:///etc/passwd"));
    }

    fn options(egress: BoundedGetEgress) -> BoundedGetOptions {
        BoundedGetOptions {
            max_bytes: 1024,
            deadline: Instant::now() + Duration::from_secs(10),
            max_redirects: 5,
            egress,
            user_agent: None,
            connect_timeout: None,
            read_timeout: None,
        }
    }

    /// Serve one canned response per connection on a
    /// loopback listener, recording each request head.
    fn serve(responses: Vec<Vec<u8>>) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let heads = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = heads.clone();
        crate::env::spawn_thread(move || {
            for response in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                    match stream.read(&mut byte) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => head.push(byte[0]),
                    }
                }
                recorded
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&head).into_owned());
                let _ = stream.write_all(&response);
            }
        });
        (format!("http://{addr}"), heads)
    }

    fn ok_response(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn unrestricted_fetch_downloads_and_counts_bytes() {
        let (base, heads) = serve(vec![ok_response("hello")]);
        let outcome = fetch_md5(
            &format!("{base}/foo.tar.gz"),
            &options(BoundedGetEgress::Unrestricted {
                proxy_from_env: false,
            }),
        );
        assert_eq!(
            outcome,
            BoundedGetOutcome::Downloaded {
                md5: format!("{:x}", md5::compute(b"hello")),
                size: 5,
                bytes_read: 5,
            }
        );
        let heads = heads.lock().unwrap();
        assert!(
            heads[0]
                .to_ascii_lowercase()
                .contains("accept-encoding: identity"),
            "{}",
            heads[0]
        );
        assert!(
            !heads[0].to_ascii_lowercase().contains("authorization"),
            "{}",
            heads[0]
        );
    }

    #[test]
    fn public_only_refuses_loopback_without_connecting() {
        let (base, heads) = serve(vec![ok_response("hello")]);
        let outcome = fetch_md5(
            &format!("{base}/foo.tar.gz"),
            &options(BoundedGetEgress::PublicOnly),
        );
        assert_eq!(outcome, unreachable(BoundedGetFailure::EgressRefused));
        assert!(heads.lock().unwrap().is_empty());
    }

    #[test]
    fn redirects_follow_to_the_bound_and_classify() {
        let redirect = |location: &str| {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .into_bytes()
        };
        // One redirect to the file downloads.
        let (base, _) = serve(vec![redirect("/real.tar.gz"), ok_response("x")]);
        assert!(matches!(
            fetch_md5(
                &format!("{base}/foo.tar.gz"),
                &options(BoundedGetEgress::Unrestricted {
                    proxy_from_env: false
                }),
            ),
            BoundedGetOutcome::Downloaded { size: 1, .. }
        ));
        // Past the redirect bound refuses as invalid.
        let (base, _) = serve(vec![redirect("/a"), redirect("/b"), ok_response("x")]);
        let mut bounded = options(BoundedGetEgress::Unrestricted {
            proxy_from_env: false,
        });
        bounded.max_redirects = 1;
        assert_eq!(
            fetch_md5(&format!("{base}/foo.tar.gz"), &bounded),
            unreachable(BoundedGetFailure::InvalidRedirect)
        );
        // A redirect to a non-http(s) scheme refuses.
        let (base, _) = serve(vec![redirect("ftp://example.org/foo.tar.gz")]);
        assert_eq!(
            fetch_md5(
                &format!("{base}/foo.tar.gz"),
                &options(BoundedGetEgress::Unrestricted {
                    proxy_from_env: false
                }),
            ),
            unreachable(BoundedGetFailure::InvalidUrl)
        );
        // A 304 is not a followable redirect.
        let (base, _) = serve(vec![
            "HTTP/1.1 304 Not Modified\r\nLocation: /real.tar.gz\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
        ]);
        assert_eq!(
            fetch_md5(
                &format!("{base}/foo.tar.gz"),
                &options(BoundedGetEgress::Unrestricted {
                    proxy_from_env: false
                }),
            ),
            unreachable(BoundedGetFailure::InvalidRedirect)
        );
    }

    #[test]
    fn status_and_encoding_classify_typed() {
        let fetch = |response: Vec<u8>| {
            let (base, _) = serve(vec![response]);
            fetch_md5(
                &format!("{base}/foo.tar.gz"),
                &options(BoundedGetEgress::Unrestricted {
                    proxy_from_env: false,
                }),
            )
        };
        assert_eq!(
            fetch(
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
            ),
            unreachable(BoundedGetFailure::HttpStatus(404))
        );
        // A 429 carries the whole tri-state: no field is
        // absent, a named wait is the longest repeated or
        // comma-combined fields name (saturated at a week,
        // however large the digit string, so caller
        // arithmetic cannot overflow on it), and a present
        // but unusable field — alone or beside a usable
        // one, in either order — is unusable, never
        // collapsed to absent.
        for (fields, expected) in [
            ("", RetryAfterSignal::Absent),
            (
                "Retry-After: 60\r\n",
                RetryAfterSignal::Wait(Duration::from_secs(60)),
            ),
            ("Retry-After: soon\r\n", RetryAfterSignal::Unusable),
            (
                "Retry-After: Wed, 21 Oct 2015 07:28:00 GMT\r\n",
                RetryAfterSignal::Unusable,
            ),
            (
                "Retry-After: 18446744073709551615\r\n",
                RetryAfterSignal::Wait(Duration::from_secs(7 * 86_400)),
            ),
            (
                "Retry-After: 999999999999999999999999999999\r\n",
                RetryAfterSignal::Wait(Duration::from_secs(7 * 86_400)),
            ),
            (
                "Retry-After: 5\r\nRetry-After: 60\r\n",
                RetryAfterSignal::Wait(Duration::from_secs(60)),
            ),
            (
                "Retry-After: 60\r\nRetry-After: 5\r\n",
                RetryAfterSignal::Wait(Duration::from_secs(60)),
            ),
            (
                "Retry-After: 60\r\nRetry-After: soon\r\n",
                RetryAfterSignal::Unusable,
            ),
            (
                "Retry-After: soon\r\nRetry-After: 60\r\n",
                RetryAfterSignal::Unusable,
            ),
            (
                "Retry-After: 5,120\r\n",
                RetryAfterSignal::Wait(Duration::from_secs(120)),
            ),
            (
                "Retry-After: 5, 120\r\n",
                RetryAfterSignal::Wait(Duration::from_secs(120)),
            ),
            ("Retry-After: 60,soon\r\n", RetryAfterSignal::Unusable),
            ("Retry-After: soon,60\r\n", RetryAfterSignal::Unusable),
            (
                "Retry-After: 5,999999999999999999999999999999\r\n",
                RetryAfterSignal::Wait(Duration::from_secs(7 * 86_400)),
            ),
        ] {
            assert_eq!(
                fetch(
                    format!(
                        "HTTP/1.1 429 Too Many Requests\r\n{fields}Content-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .into_bytes()
                ),
                unreachable(BoundedGetFailure::RateLimited {
                    retry_after: expected
                }),
                "fields: {fields:?}"
            );
        }
        assert_eq!(
            fetch("HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx".into()),
            unreachable(BoundedGetFailure::UnsupportedEncoding)
        );
    }

    #[test]
    fn missing_recording_requires_an_explicit_identity_declaration() {
        // Without the wire recording, absent Content-Encoding
        // fields prove nothing: a decoded multi-coding
        // response arrives with its fields stripped, exactly
        // like an unencoded one. Only every visible field
        // declaring identity passes.
        let headers = |values: &[&str]| {
            let mut headers = ureq::http::HeaderMap::new();
            for value in values {
                headers.append(ureq::http::header::CONTENT_ENCODING, value.parse().unwrap());
            }
            headers
        };
        assert!(unsupported_encoding(None, &headers(&[])));
        assert!(!unsupported_encoding(None, &headers(&["identity"])));
        assert!(!unsupported_encoding(
            None,
            &headers(&["identity", "Identity"])
        ));
        assert!(unsupported_encoding(None, &headers(&["identity", "br"])));
        assert!(unsupported_encoding(None, &headers(&["gzip"])));
        // A recording that landed decides on its own: no
        // coding declared on the wire is identity even when
        // the visible headers carry no field.
        let recorded = crate::http_recording::OriginalCoding::default();
        assert!(!unsupported_encoding(Some(&recorded), &headers(&[])));
    }

    #[test]
    fn byte_cap_reads_too_large_and_spent_deadline_reads_timeout() {
        let (base, _) = serve(vec![ok_response("0123456789")]);
        let mut capped = options(BoundedGetEgress::Unrestricted {
            proxy_from_env: false,
        });
        capped.max_bytes = 4;
        // Content-Length alone refuses, reading nothing.
        assert_eq!(
            fetch_md5(&format!("{base}/foo.tar.gz"), &capped),
            BoundedGetOutcome::TooLarge { bytes_read: 0 }
        );
        // Without a length, the counting read stops at cap+1.
        let (base, _) = serve(vec![
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n0123456789".into(),
        ]);
        assert_eq!(
            fetch_md5(&format!("{base}/foo.tar.gz"), &capped),
            BoundedGetOutcome::TooLarge { bytes_read: 5 }
        );
        let mut spent = options(BoundedGetEgress::Unrestricted {
            proxy_from_env: false,
        });
        spent.deadline = Instant::now();
        // Zero bytes read, like the Content-Length refusal
        // above, but the cause is the deadline: it must
        // not read as a size-cap skip.
        assert_eq!(
            fetch_md5("https://example.org/foo.tar.gz", &spent),
            unreachable(BoundedGetFailure::DeadlineExceeded)
        );
    }

    #[test]
    fn gzip_and_x_gzip_decode_to_the_file_bytes() {
        // gzip("hello"), mtime 0: ureq decodes it, the md5
        // and cap judge the decoded bytes.
        let gz: [u8; 25] = [
            31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 203, 72, 205, 201, 201, 7, 0, 134, 166, 16, 54, 5,
            0, 0, 0,
        ];
        let fetch = |encoding_headers: &str| {
            let mut response = format!(
                "HTTP/1.1 200 OK\r\n{encoding_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
                gz.len()
            )
            .into_bytes();
            response.extend_from_slice(&gz);
            let (base, _) = serve(vec![response]);
            fetch_md5(
                &format!("{base}/foo.tar.gz"),
                &options(BoundedGetEgress::Unrestricted {
                    proxy_from_env: false,
                }),
            )
        };
        let downloaded = BoundedGetOutcome::Downloaded {
            md5: format!("{:x}", md5::compute(b"hello")),
            size: 5,
            bytes_read: 5,
        };
        // A single gzip coding decodes, under either
        // spelling and any case.
        assert_eq!(fetch("Content-Encoding: gzip\r\n"), downloaded);
        assert_eq!(fetch("Content-Encoding: x-gzip\r\n"), downloaded);
        assert_eq!(fetch("Content-Encoding: GZip\r\n"), downloaded);
        // A second coding beside the leading gzip refuses:
        // ureq decodes one layer and strips both fields,
        // so only the wire recording sees the second.
        assert_eq!(
            fetch("Content-Encoding: gzip\r\nContent-Encoding: br\r\n"),
            unreachable(BoundedGetFailure::UnsupportedEncoding)
        );
        assert_eq!(
            fetch("Content-Encoding: x-gzip\r\nContent-Encoding: gzip\r\n"),
            unreachable(BoundedGetFailure::UnsupportedEncoding)
        );
        assert_eq!(
            fetch("Content-Encoding: gzip, br\r\n"),
            unreachable(BoundedGetFailure::UnsupportedEncoding)
        );
    }

    #[test]
    fn egress_refusal_classifies_by_marker_not_kind() {
        // The judged resolver's marked refusal is egress,
        // through io wrapping too.
        let marked = egress_refusal_error("internal".to_string());
        assert_eq!(
            classify_call_error(&ureq::Error::Io(marked)),
            BoundedGetFailure::EgressRefused
        );
        let wrapped = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            egress_refusal_error("internal".to_string()),
        );
        assert_eq!(
            classify_call_error(&ureq::Error::Io(wrapped)),
            BoundedGetFailure::EgressRefused
        );
        // An OS PermissionDenied — connect EACCES, a spawn
        // refused — carries no marker and is transport,
        // however it is spelled.
        for os_denied in [
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied by the OS"),
        ] {
            assert_eq!(os_denied.kind(), std::io::ErrorKind::PermissionDenied);
            assert_eq!(
                classify_call_error(&ureq::Error::Io(os_denied)),
                BoundedGetFailure::Transport
            );
        }
        // The resolver's own internal-literal refusal
        // carries the marker end to end.
        use ureq::unversioned::resolver::Resolver as _;
        let resolver = PublicOnlyResolver {
            deadline: Instant::now() + Duration::from_secs(5),
        };
        let config = ureq::Agent::config_builder().proxy(None).build();
        let err = resolver
            .resolve(
                &"http://10.0.0.5/foo.tar.gz"
                    .parse::<ureq::http::Uri>()
                    .unwrap(),
                &config,
                ureq::unversioned::transport::NextTimeout::default(),
            )
            .unwrap_err();
        assert_eq!(classify_call_error(&err), BoundedGetFailure::EgressRefused);
        // An empty DNS answer is a resolution failure,
        // never an egress judgement.
        assert_eq!(
            judge_resolved_addresses(Vec::new()),
            Err(ResolvedJudgement::NoAddress)
        );
    }

    #[test]
    fn public_redirect_to_internal_refuses_without_connecting() {
        let public = options(BoundedGetEgress::PublicOnly);
        // A public hop redirecting inward refuses as
        // egress, judged before the target is followed:
        // internal literal, internal naming and a
        // metadata address alike.
        for location in [
            "http://127.0.0.1/admin",
            "http://10.0.0.5/foo.tar.gz",
            "http://169.254.169.254/latest/meta-data/",
            "http://printer.local/foo.tar.gz",
            "//192.168.1.1/foo.tar.gz",
        ] {
            assert_eq!(
                redirect_target("https://example.org/foo.tar.gz", location, 0, &public),
                Err(BoundedGetFailure::EgressRefused),
                "{location}"
            );
        }
        // The same target under unrestricted egress is the
        // caller's own internal mirror: followed.
        let unrestricted = options(BoundedGetEgress::Unrestricted {
            proxy_from_env: false,
        });
        assert_eq!(
            redirect_target(
                "https://example.org/foo.tar.gz",
                "http://127.0.0.1/admin",
                0,
                &unrestricted
            ),
            Ok("http://127.0.0.1/admin".to_string())
        );
        // A public redirect target passes, a non-http(s)
        // one is the invalid URL it is, and the bound
        // still refuses first.
        assert_eq!(
            redirect_target(
                "https://example.org/foo.tar.gz",
                "https://cdn.example.org/foo.tar.gz",
                0,
                &public
            ),
            Ok("https://cdn.example.org/foo.tar.gz".to_string())
        );
        assert_eq!(
            redirect_target(
                "https://example.org/foo.tar.gz",
                "ftp://example.org/foo.tar.gz",
                0,
                &public
            ),
            Err(BoundedGetFailure::InvalidUrl)
        );
        assert_eq!(
            redirect_target(
                "https://example.org/foo.tar.gz",
                "/real.tar.gz",
                public.max_redirects,
                &public
            ),
            Err(BoundedGetFailure::InvalidRedirect)
        );
        // The refused target is never connected to: the
        // loopback listener a redirect would name sees no
        // request when the target hop is fetched under
        // public-only egress.
        let (base, heads) = serve(vec![ok_response("hello")]);
        let target = redirect_target(
            "https://example.org/foo.tar.gz",
            &format!("{base}/foo.tar.gz"),
            0,
            &public,
        );
        assert_eq!(target, Err(BoundedGetFailure::EgressRefused));
        assert!(heads.lock().unwrap().is_empty());
    }

    #[test]
    fn hanging_resolver_times_out_and_cap_refuses() {
        let started = Instant::now();
        let answer: std::io::Result<Vec<std::net::SocketAddr>> = resolve_bounded(
            "hung.example.com",
            started + Duration::from_millis(300),
            || {
                std::thread::sleep(Duration::from_secs(3));
                Ok(Vec::new())
            },
        );
        assert_eq!(answer.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
        let refused: std::io::Result<Vec<std::net::SocketAddr>> = resolve_bounded_with_cap(
            "capped.example.com",
            Instant::now() + Duration::from_secs(5),
            0,
            || Ok(Vec::new()),
        );
        assert_eq!(
            refused.unwrap_err().kind(),
            std::io::ErrorKind::ResourceBusy
        );
    }
}
