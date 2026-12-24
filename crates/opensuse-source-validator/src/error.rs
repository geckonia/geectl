//! The validator crate's error type: a kind, a context string,
//! and — for errors an adapter (geectl) hands across the seam —
//! the adapter's own rendered form and kind code, so a finding
//! that quotes the error and a caller that maps it back keep the
//! original wording and kind exactly.

use std::fmt;
use std::time::Duration;

/// The kinds of failure the validators themselves produce.
/// Adapter errors keep their own kind code alongside (see
/// [`Error::from_adapter`]); this enum is only what the crate
/// originates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// The requested resource does not exist.
    NotFound,
    /// Content bytes cannot be decoded as the text they claim
    /// to be.
    UndecodableContent,
    /// Content is in an encoding the crate does not decode
    /// (UTF-32).
    UnsupportedContentEncoding,
    /// The caller's input is invalid.
    InvalidInput,
    /// An internal error (a bug, or an adapter failure with no
    /// closer kind here).
    InternalError,
}

impl ErrorKind {
    /// The stable machine-readable code, matching geectl's
    /// error store for the same kind.
    pub fn code(self) -> &'static str {
        match self {
            ErrorKind::NotFound => "not_found",
            ErrorKind::UndecodableContent => "undecodable_content",
            ErrorKind::UnsupportedContentEncoding => "unsupported_content_encoding",
            ErrorKind::InvalidInput => "invalid_input",
            ErrorKind::InternalError => "internal_error",
        }
    }

    /// What happened, in one sentence, matching geectl's error
    /// store for the same kind.
    pub fn message(self) -> &'static str {
        match self {
            ErrorKind::NotFound => "the requested resource does not exist",
            ErrorKind::UndecodableContent => "the content cannot be decoded as text",
            ErrorKind::UnsupportedContentEncoding => "the content encoding is not supported",
            ErrorKind::InvalidInput => "the input is invalid",
            ErrorKind::InternalError => "an internal error occurred",
        }
    }
}

/// One validator failure: kind plus context. Never carries a
/// credential; contexts that name a URL are sanitized by the
/// caller before they get here, as in geectl.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    context: String,
    /// Adapter fidelity: the originating error's kind code,
    /// rendered form, and remediation, when an adapter handed
    /// this error across the seam. Display prefers the rendered
    /// form so quoted findings read exactly as they did before
    /// the split; the adapter maps the code back to its own
    /// kind on return.
    adapter: Option<Box<AdapterError>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AdapterError {
    code: String,
    rendered: String,
    remediation: Option<String>,
    status: Option<u16>,
    retry_after: AdapterRetryAfter,
}

/// The adapter's `Retry-After` signal, mirrored so the roundtrip
/// keeps the no-retry decision the transport made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum AdapterRetryAfter {
    Absent,
    Wait(Duration),
    Unusable,
}

impl Error {
    /// A crate-originated error.
    pub fn new(kind: ErrorKind, context: impl Into<String>) -> Self {
        Error {
            kind,
            context: context.into(),
            adapter: None,
        }
    }

    /// An adapter-originated error crossing the seam (geectl's
    /// downloader / committed-files impls). `kind` is the
    /// closest crate kind; `code`, `rendered`, `remediation`,
    /// `status`, and `retry_after` preserve the adapter error
    /// exactly for display and for the adapter's own
    /// back-mapping.
    #[doc(hidden)]
    pub fn from_adapter(
        kind: ErrorKind,
        context: impl Into<String>,
        code: impl Into<String>,
        rendered: impl Into<String>,
        remediation: Option<String>,
        status: Option<u16>,
        retry_after: AdapterRetryAfter,
    ) -> Self {
        Error {
            kind,
            context: context.into(),
            adapter: Some(Box::new(AdapterError {
                code: code.into(),
                rendered: rendered.into(),
                remediation,
                status,
                retry_after,
            })),
        }
    }

    /// The crate kind.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The context string (may be empty).
    pub fn context(&self) -> &str {
        &self.context
    }

    /// The adapter's original kind code, when adapter-originated.
    #[doc(hidden)]
    pub fn adapter_code(&self) -> Option<&str> {
        self.adapter.as_ref().map(|a| a.code.as_str())
    }

    /// The adapter's remediation, when adapter-originated.
    #[doc(hidden)]
    pub fn adapter_remediation(&self) -> Option<&str> {
        self.adapter.as_ref().and_then(|a| a.remediation.as_deref())
    }

    /// The adapter's HTTP status, when adapter-originated.
    #[doc(hidden)]
    pub fn adapter_status(&self) -> Option<u16> {
        self.adapter.as_ref().and_then(|a| a.status)
    }

    /// The adapter's `Retry-After` signal, when
    /// adapter-originated.
    #[doc(hidden)]
    pub fn adapter_retry_after(&self) -> Option<AdapterRetryAfter> {
        self.adapter.as_ref().map(|a| a.retry_after)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(adapter) = &self.adapter {
            return write!(f, "{}", adapter.rendered);
        }
        if self.context.is_empty() {
            write!(f, "{}: {}", self.kind.code(), self.kind.message())
        } else {
            write!(
                f,
                "{}: {} ({})",
                self.kind.code(),
                self.kind.message(),
                self.context
            )
        }
    }
}

impl std::error::Error for Error {}
