use super::SrPayload;
use super::{RequestSearch, RequestState};
use crate::auth::Credentials;
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::error::RetryAfterSignal;
use crate::http::{HttpClient, MAX_BODY_BYTES, MirrorHop, follow_mirror_redirects};
use crate::url::build_url;
use std::collections::HashMap;
use std::collections::HashSet;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

/// A canned transport error: a `NotFound` carries status 404, as
/// the real transport always attaches the status to a 404/410 —
/// a kind-only `NotFound` is unphysical, and absence guards match
/// the typed status, so a bare kind would read as "not absent"
/// everywhere. A 410 stays explicit through the
/// `with_*_error_status` fixtures.
fn canned_error(kind: ErrorKind, message: String) -> GeectlError {
    let err = GeectlError::new(kind, message);
    if kind == ErrorKind::NotFound {
        err.with_status(404)
    } else {
        err
    }
}

/// A message-bearing canned error: no explicit status keeps the
/// canned default, an explicit status (a 410) overrides it.
fn canned_error_text(kind: ErrorKind, message: String, status: Option<u16>) -> GeectlError {
    let err = canned_error(kind, message);
    match status {
        Some(status) => err.with_status(status),
        None => err,
    }
}

/// A scratch directory under the system temp dir, removed on
/// drop. The counter keeps parallel tests in one process apart.
pub(crate) struct TestTempDir(pub(crate) std::path::PathBuf, std::sync::atomic::AtomicBool);

impl TestTempDir {
    pub(crate) fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let dir = crate::env::temp_dir().join(format!(
            "geectl-test-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        TestTempDir(dir, std::sync::atomic::AtomicBool::new(false))
    }

    /// Keep the directory: the guard drops without deleting it.
    /// A populated fake home must be retained before its path is
    /// exposed through HOME: a git child may still hold the path
    /// after the test ends, and deleting it leaves the stale
    /// child reading a directory that no longer exists.
    pub(crate) fn keep(&self) {
        self.1.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        if !self.1.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// Run one test in a fresh process with a controlled
/// environment: the helper reads its variables from the real
/// process environment, so the production env path is exercised
/// end to end. The helper test (named by `path`) runs only when
/// its marker variable is set and does nothing when run
/// directly. Variables pinned on this thread ride along through
/// `crate::env::command`; the explicit `vars` are applied after
/// them and win.
#[cfg(test)]
pub(crate) fn run_test_in_subprocess(path: &str, vars: &[(&str, &str)]) {
    let exe = std::env::current_exe().expect("current test binary");
    let mut cmd = crate::env::command(&exe);
    cmd.arg(path).arg("--exact").arg("--nocapture");
    for (name, _) in vars {
        cmd.env_remove(name);
    }
    for (name, value) in vars {
        cmd.env(name, value);
    }
    let out = cmd.output().expect("spawn helper");
    assert!(
        out.status.success(),
        "{path} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// An environment variable pinned on this thread for the
/// guard's lifetime, restored on drop (see `crate::env`): the
/// process environment is never mutated, so parallel tests
/// cannot race each other through it, and child commands and
/// spawned threads see the pinned value. The guard is not
/// `Send`: the pin lives on the pinning thread. Guards on one
/// name drop in LIFO order; dropping out of order panics.
pub(crate) struct RestoreVar(
    &'static str,
    Option<crate::env::PreviousOverride>,
    std::marker::PhantomData<*mut ()>,
);

impl RestoreVar {
    pub(crate) fn set(name: &'static str, value: &str) -> Self {
        RestoreVar(
            name,
            Some(crate::env::set_override(
                name,
                Some(std::ffi::OsString::from(value)),
            )),
            std::marker::PhantomData,
        )
    }

    #[cfg(unix)]
    pub(crate) fn set_os(name: &'static str, value: std::ffi::OsString) -> Self {
        RestoreVar(
            name,
            Some(crate::env::set_override(name, Some(value))),
            std::marker::PhantomData,
        )
    }

    pub(crate) fn remove(name: &'static str) -> Self {
        RestoreVar(
            name,
            Some(crate::env::set_override(name, None)),
            std::marker::PhantomData,
        )
    }
}

impl Drop for RestoreVar {
    fn drop(&mut self) {
        if let Some(previous) = self.1.take() {
            crate::env::restore_override(self.0, previous);
        }
    }
}

/// Pin the variables `effective_config` reads as unset, so the
/// ambient environment cannot change the resolution: the
/// endpoint and format variables, and the `.env` opt-in that
/// would fill them from a file.
pub(crate) fn pin_effective_env_unset() -> Vec<RestoreVar> {
    vec![
        RestoreVar::remove(crate::config::OBS_URL_VAR),
        RestoreVar::remove(crate::config::GITEA_URL_VAR),
        RestoreVar::remove(crate::config::FORMAT_VAR),
        RestoreVar::remove("GEECTL_DOTENV"),
    ]
}

/// One recorded `get_with_headers` call: the URL, and the
/// (name, value) header pairs it carried.
type HeaderCall = (String, Vec<(String, String)>);

/// One recorded `get_bytes_with_headers` call: the URL, the
/// (name, value) header pairs it carried, the byte cap, and
/// whether credentials travelled with it.
type CappedBytesCall = (String, Vec<(String, String)>, usize, bool);

/// One canned GET answer carrying a Retry-After signal on error.
type SignalResult = Result<String, (ErrorKind, RetryAfterSignal)>;

/// One canned POST error: kind, message, and the HTTP status
/// riding on it when the fixture models the transport's shape.
type ErrorText = (ErrorKind, String, Option<u16>);

/// A fake HTTP client with canned responses, for fixtures. GET,
/// POST, PATCH, and DELETE are keyed separately by URL; a URL with
/// no canned response is a transport error. Calls are recorded so
/// tests can assert on the method, the URL, whether auth was
/// sent, and (for POST and PATCH) the body.
pub(crate) struct FakeHttp {
    gets: Mutex<HashMap<String, String>>,
    get_sequences: Mutex<HashMap<String, VecDeque<String>>>,
    get_errors: Mutex<HashMap<String, ErrorKind>>,
    get_error_retry_afters: Mutex<HashMap<String, (ErrorKind, RetryAfterSignal)>>,
    get_error_statuses: Mutex<HashMap<String, (ErrorKind, u16)>>,
    get_error_sequences: Mutex<HashMap<String, VecDeque<ErrorKind>>>,
    get_error_texts: Mutex<HashMap<String, ErrorText>>,
    get_result_sequences: Mutex<HashMap<String, VecDeque<Result<String, ErrorKind>>>>,
    get_signal_result_sequences: Mutex<HashMap<String, VecDeque<SignalResult>>>,
    /// The canned event-stream body for `get_event_stream`.
    event_stream: Mutex<Option<String>>,
    /// Bodies for successive `get_event_stream` opens, in order.
    event_stream_sequence: Mutex<VecDeque<String>>,
    /// Delay each `get_event_stream` open by this long.
    event_stream_delay: std::time::Duration,
    /// Answer `get_event_stream` with a stream that stays open
    /// and silent.
    event_stream_silent: bool,
    /// Open attempts counted by `get_event_stream`.
    event_stream_opens: AtomicUsize,
    posts: Mutex<HashMap<String, String>>,
    post_sequences: Mutex<HashMap<String, VecDeque<String>>>,
    /// Hooks run after recording each POST of a URL, before
    /// answering it: a test can mutate the fixture mid-exchange
    /// — restage a file between the validate pass and the retry
    /// PUT, for instance — so the test can tell a snapshot read
    /// from a live read. A hook must not call back into the fake.
    post_hooks: Mutex<HashMap<String, std::sync::Arc<dyn Fn() + Send + Sync>>>,
    post_errors: Mutex<HashMap<String, VecDeque<ErrorKind>>>,
    post_error_statuses: Mutex<HashMap<String, VecDeque<(ErrorKind, u16)>>>,
    post_error_may_have_applied: Mutex<HashSet<String>>,
    post_error_texts: Mutex<HashMap<String, ErrorText>>,
    post_error_retry_afters: Mutex<HashMap<String, (ErrorKind, RetryAfterSignal)>>,
    post_error_retry_after_sequences:
        Mutex<HashMap<String, VecDeque<(ErrorKind, RetryAfterSignal)>>>,
    patches: Mutex<HashMap<String, String>>,
    patch_errors: Mutex<HashMap<String, VecDeque<ErrorKind>>>,
    deletes: Mutex<HashMap<String, String>>,
    delete_errors: Mutex<HashMap<String, ErrorKind>>,
    delete_error_sequences: Mutex<HashMap<String, VecDeque<ErrorKind>>>,
    delete_error_statuses: Mutex<HashMap<String, VecDeque<(ErrorKind, u16)>>>,
    delete_error_may_have_applied: Mutex<HashSet<String>>,
    delete_error_retry_afters: Mutex<HashMap<String, (ErrorKind, RetryAfterSignal)>>,
    delete_error_retry_after_sequences:
        Mutex<HashMap<String, VecDeque<(ErrorKind, RetryAfterSignal)>>>,
    puts: Mutex<HashMap<String, String>>,
    put_errors: Mutex<HashMap<String, VecDeque<ErrorKind>>>,
    put_error_retry_afters: Mutex<HashMap<String, (ErrorKind, RetryAfterSignal)>>,
    get_calls: Mutex<Vec<(String, bool)>>,
    whole_file_get_calls: Mutex<Vec<(String, bool)>>,
    get_with_headers_calls: Mutex<Vec<HeaderCall>>,
    get_bearer_tokens: Mutex<Vec<(String, Option<String>)>>,
    get_bytes: Mutex<HashMap<String, Vec<u8>>>,
    get_bytes_error_sequences: Mutex<HashMap<String, VecDeque<ErrorKind>>>,
    get_bytes_cap_errors: Mutex<HashSet<String>>,
    get_to_file: Mutex<HashMap<String, Vec<u8>>>,
    get_to_file_errors: Mutex<HashMap<String, ErrorKind>>,
    get_to_file_error_writes: Mutex<HashMap<String, Vec<u8>>>,
    get_to_file_error_sequences: Mutex<HashMap<String, VecDeque<ErrorKind>>>,
    get_to_file_cap_errors: Mutex<HashSet<String>>,
    get_to_file_calls: Mutex<Vec<(String, bool)>>,
    get_to_file_capped_calls: Mutex<Vec<(String, u64, bool)>>,
    mirror_files: Mutex<HashMap<String, Vec<u8>>>,
    mirror_redirects: Mutex<HashMap<String, String>>,
    mirror_errors: Mutex<HashMap<String, ErrorKind>>,
    mirror_error_writes: Mutex<HashMap<String, Vec<u8>>>,
    mirror_calls: Mutex<Vec<(String, bool)>>,
    get_bytes_calls: Mutex<Vec<(String, bool)>>,
    get_bytes_capped_calls: Mutex<Vec<(String, usize, bool)>>,
    /// The designated recovery requests in order, by URL: a
    /// test pinning a download's recovery designation asserts
    /// here — the plain forms never record.
    recovery_calls: Mutex<Vec<String>>,
    get_bytes_with_headers_calls: Mutex<Vec<CappedBytesCall>>,
    /// Hold each `get_bytes` call this long before answering, so a
    /// test can tell parallel calls apart from sequential ones.
    get_bytes_delay: std::time::Duration,
    /// `get_bytes` calls in flight right now.
    get_bytes_in_flight: AtomicUsize,
    /// The most `get_bytes` calls in flight at once so far.
    get_bytes_max_in_flight: AtomicUsize,
    post_calls: Mutex<Vec<(String, String, bool)>>,
    delete_calls: Mutex<Vec<(String, bool)>>,
    delete_json_calls: Mutex<Vec<(String, String, bool)>>,
    delete_xml_calls: Mutex<Vec<(String, String, bool)>>,
    patch_calls: Mutex<Vec<(String, String, bool)>>,
    mutation_calls: Mutex<Vec<(String, String)>>,
    put_calls: Mutex<Vec<(String, String, bool)>>,
    /// Hooks run after recording each byte PUT of a URL, before
    /// answering it: a test can mutate the fixture mid-exchange
    /// — restage a file between two staged PUTs, for instance —
    /// so the test can tell a snapshot read from a live read. A
    /// hook must not call back into the fake.
    put_hooks: Mutex<HashMap<String, std::sync::Arc<dyn Fn() + Send + Sync>>>,
    put_bytes: Mutex<HashMap<String, String>>,
    put_bytes_calls: Mutex<Vec<(String, Vec<u8>, bool)>>,
}

impl FakeHttp {
    pub(crate) fn new() -> Self {
        FakeHttp {
            gets: Mutex::new(HashMap::new()),
            get_sequences: Mutex::new(HashMap::new()),
            get_errors: Mutex::new(HashMap::new()),
            get_error_retry_afters: Mutex::new(HashMap::new()),
            get_error_statuses: Mutex::new(HashMap::new()),
            get_error_sequences: Mutex::new(HashMap::new()),
            get_error_texts: Mutex::new(HashMap::new()),
            get_result_sequences: Mutex::new(HashMap::new()),
            get_signal_result_sequences: Mutex::new(HashMap::new()),
            event_stream: Mutex::new(None),
            event_stream_sequence: Mutex::new(VecDeque::new()),
            event_stream_delay: std::time::Duration::ZERO,
            event_stream_silent: false,
            event_stream_opens: AtomicUsize::new(0),
            posts: Mutex::new(HashMap::new()),
            post_sequences: Mutex::new(HashMap::new()),
            post_hooks: Mutex::new(HashMap::new()),
            post_errors: Mutex::new(HashMap::new()),
            post_error_statuses: Mutex::new(HashMap::new()),
            post_error_may_have_applied: Mutex::new(HashSet::new()),
            post_error_texts: Mutex::new(HashMap::new()),
            post_error_retry_afters: Mutex::new(HashMap::new()),
            post_error_retry_after_sequences: Mutex::new(HashMap::new()),
            patches: Mutex::new(HashMap::new()),
            patch_errors: Mutex::new(HashMap::new()),
            deletes: Mutex::new(HashMap::new()),
            delete_errors: Mutex::new(HashMap::new()),
            delete_error_sequences: Mutex::new(HashMap::new()),
            delete_error_statuses: Mutex::new(HashMap::new()),
            delete_error_may_have_applied: Mutex::new(HashSet::new()),
            delete_error_retry_afters: Mutex::new(HashMap::new()),
            delete_error_retry_after_sequences: Mutex::new(HashMap::new()),
            puts: Mutex::new(HashMap::new()),
            put_errors: Mutex::new(HashMap::new()),
            put_error_retry_afters: Mutex::new(HashMap::new()),
            get_calls: Mutex::new(Vec::new()),
            whole_file_get_calls: Mutex::new(Vec::new()),
            get_with_headers_calls: Mutex::new(Vec::new()),
            get_bearer_tokens: Mutex::new(Vec::new()),
            get_bytes: Mutex::new(HashMap::new()),
            get_bytes_error_sequences: Mutex::new(HashMap::new()),
            get_bytes_cap_errors: Mutex::new(HashSet::new()),
            get_to_file: Mutex::new(HashMap::new()),
            get_to_file_errors: Mutex::new(HashMap::new()),
            get_to_file_error_writes: Mutex::new(HashMap::new()),
            get_to_file_error_sequences: Mutex::new(HashMap::new()),
            get_to_file_cap_errors: Mutex::new(HashSet::new()),
            get_to_file_calls: Mutex::new(Vec::new()),
            get_to_file_capped_calls: Mutex::new(Vec::new()),
            mirror_files: Mutex::new(HashMap::new()),
            mirror_redirects: Mutex::new(HashMap::new()),
            mirror_errors: Mutex::new(HashMap::new()),
            mirror_error_writes: Mutex::new(HashMap::new()),
            mirror_calls: Mutex::new(Vec::new()),
            get_bytes_calls: Mutex::new(Vec::new()),
            get_bytes_capped_calls: Mutex::new(Vec::new()),
            recovery_calls: Mutex::new(Vec::new()),
            get_bytes_with_headers_calls: Mutex::new(Vec::new()),
            get_bytes_delay: std::time::Duration::ZERO,
            get_bytes_in_flight: AtomicUsize::new(0),
            get_bytes_max_in_flight: AtomicUsize::new(0),
            post_calls: Mutex::new(Vec::new()),
            delete_calls: Mutex::new(Vec::new()),
            delete_json_calls: Mutex::new(Vec::new()),
            delete_xml_calls: Mutex::new(Vec::new()),
            patch_calls: Mutex::new(Vec::new()),
            mutation_calls: Mutex::new(Vec::new()),
            put_calls: Mutex::new(Vec::new()),
            put_hooks: Mutex::new(HashMap::new()),
            put_bytes: Mutex::new(HashMap::new()),
            put_bytes_calls: Mutex::new(Vec::new()),
        }
    }

    /// Register the ordinary project-meta read for `project`:
    /// the project exists, carries no `<scmsync>`, and carries
    /// group `factory-maintainers` as explicit maintainer.
    /// Opt-in per fixture: an unregistered project-meta read is
    /// an error like any other unregistered GET, so a guard
    /// fixture that expects a missing, hidden, scmsync-fed, or
    /// maintainer-less project registers that body or error
    /// itself instead of being masked by an invented default.
    pub(crate) fn with_project_meta(self, project: &str) -> Self {
        self.with_get(
            &format!("https://api.opensuse.org/source/{project}/_meta"),
            &format!(
                "<project name=\"{project}\"><title>{project}</title><group groupid=\"factory-maintainers\" role=\"maintainer\"/></project>"
            ),
        )
    }

    pub(crate) fn with_get(self, url: &str, body: &str) -> Self {
        self.gets
            .lock()
            .unwrap()
            .insert(url.to_string(), body.to_string());
        self
    }

    /// The maintenance search URL for `project` on the instance
    /// at `base`: the key the maintained-product guard's
    /// attribute lookup reads. Built through the production URL
    /// builder, never hand-rolled: the canned URL is whatever
    /// production builds, so a builder change cannot silently
    /// unmatch the tests.
    pub(crate) fn maintenance_search_url(base: &str, project: &str) -> String {
        build_url(
            base,
            &["search", "project", "id"],
            &[(
                "match",
                &format!("maintenance/maintains/@project='{project}'"),
            )],
        )
    }

    /// Can an empty maintenance search for `project` on the
    /// default instance: the guard's attribute lookup finds no
    /// maintainer, so the target is allowed. One canned GET per
    /// guarded target; cross-instance tests can the target
    /// instance's URL with `maintenance_search_url` instead.
    pub(crate) fn with_maintenance_search_empty(self, project: &str) -> Self {
        let url = Self::maintenance_search_url("https://api.opensuse.org", project);
        self.with_get(&url, "<collection matches=\"0\"></collection>")
    }

    /// The devel-package search URL for `project`/`package` on
    /// the instance at `base`: the key the reverse devel lookup
    /// reads. Built through the production URL builder, never
    /// hand-rolled, like `maintenance_search_url`.
    pub(crate) fn devel_package_search_url(base: &str, project: &str, package: &str) -> String {
        build_url(
            base,
            &["search", "package"],
            &[(
                "match",
                &format!("devel/@project='{project}' and devel/@package='{package}'"),
            )],
        )
    }

    /// Answer successive GETs of `url` with `bodies` in order;
    /// once the queue is empty, the plain canned response (if
    /// any) answers.
    pub(crate) fn with_get_sequence(self, url: &str, bodies: &[&str]) -> Self {
        self.get_sequences.lock().unwrap().insert(
            url.to_string(),
            bodies.iter().map(|body| body.to_string()).collect(),
        );
        self
    }

    pub(crate) fn with_get_bytes(self, url: &str, body: &[u8]) -> Self {
        self.get_bytes
            .lock()
            .unwrap()
            .insert(url.to_string(), body.to_vec());
        self
    }

    /// Hold each `get_bytes` call for `delay` before answering, so
    /// a test can tell parallel calls apart from sequential ones:
    /// with several workers in flight at once the recorded maximum
    /// concurrency rises above one.
    pub(crate) fn with_get_bytes_delay(mut self, delay: std::time::Duration) -> Self {
        self.get_bytes_delay = delay;
        self
    }

    pub(crate) fn with_get_error(self, url: &str, kind: ErrorKind) -> Self {
        self.get_errors
            .lock()
            .unwrap()
            .insert(url.to_string(), kind);
        self
    }

    /// Answer GETs of `url` with this error carrying this
    /// `Retry-After` signal: lets a test model a throttled
    /// read-back or poll read, headerless or unusable.
    pub(crate) fn with_get_error_retry_after_signal(
        self,
        url: &str,
        kind: ErrorKind,
        signal: RetryAfterSignal,
    ) -> Self {
        self.get_error_retry_afters
            .lock()
            .unwrap()
            .insert(url.to_string(), (kind, signal));
        self
    }

    /// Answer GETs of `url` with this error carrying this HTTP
    /// status: the GET twin of `with_post_error_status` — lets a
    /// test model a read-back that fails with a 403 rather than
    /// a bare kind.
    pub(crate) fn with_get_error_status(self, url: &str, kind: ErrorKind, status: u16) -> Self {
        self.get_error_statuses
            .lock()
            .unwrap()
            .insert(url.to_string(), (kind, status));
        self
    }

    /// Answer GETs of `url` with this error and message: lets a
    /// test model an error the verdict reads by substring (a
    /// "service in progress" failure). The status contract is
    /// the canned one: a `NotFound` carries 404, as the
    /// kind-only fixture does; `with_get_error_text_status`
    /// overrides it.
    pub(crate) fn with_get_error_text(self, url: &str, kind: ErrorKind, message: &str) -> Self {
        self.get_error_texts
            .lock()
            .unwrap()
            .insert(url.to_string(), (kind, message.to_string(), None));
        self
    }

    /// Answer GETs of `url` with this error, message, and HTTP
    /// status: the GET twin of `with_post_error_text_status`.
    pub(crate) fn with_get_error_text_status(
        self,
        url: &str,
        kind: ErrorKind,
        message: &str,
        status: u16,
    ) -> Self {
        self.get_error_texts
            .lock()
            .unwrap()
            .insert(url.to_string(), (kind, message.to_string(), Some(status)));
        self
    }

    /// Answer `get_event_stream` with `body`: lets a test model a
    /// feed wake-up. Without it the stream refuses, as a client
    /// that cannot stream does.
    pub(crate) fn with_get_event_stream(self, body: &str) -> Self {
        *self.event_stream.lock().unwrap() = Some(body.to_string());
        self
    }

    /// Answer successive `get_event_stream` opens with these
    /// bodies, in order; once the queue is empty the canned
    /// `event_stream` body answers. Lets a test model a feed
    /// that drops and reconnects.
    pub(crate) fn with_get_event_stream_sequence(self, bodies: &[&str]) -> Self {
        *self.event_stream_sequence.lock().unwrap() =
            bodies.iter().map(|body| body.to_string()).collect();
        self
    }

    /// Delay each `get_event_stream` open by this long: lets a
    /// test model a stalled feed. An open delayed past its
    /// `open_timeout` fails with a timeout instead.
    pub(crate) fn with_get_event_stream_delay(mut self, delay: std::time::Duration) -> Self {
        self.event_stream_delay = delay;
        self
    }

    /// Answer `get_event_stream` with a stream that stays open
    /// and silent: lets a test model a feed that answers, then
    /// never sends an event.
    pub(crate) fn with_get_event_stream_silent(mut self) -> Self {
        self.event_stream_silent = true;
        self
    }

    /// How many times `get_event_stream` was called: lets a
    /// test assert how many opens a wait attempted.
    pub(crate) fn event_stream_opens(&self) -> usize {
        self.event_stream_opens.load(Ordering::SeqCst)
    }

    /// Answer the next GETs of `url` with these errors, in order;
    /// once the queue is empty the canned `gets` body answers. The
    /// GET twin of `with_post_error_sequence`: lets a test model a
    /// resource that does not exist yet and then appears (a fork
    /// pre-check 404 followed by the re-read 200).
    pub(crate) fn with_get_error_sequence(self, url: &str, kinds: &[ErrorKind]) -> Self {
        self.get_error_sequences
            .lock()
            .unwrap()
            .insert(url.to_string(), kinds.iter().copied().collect());
        self
    }

    /// Answer the next GETs of `url` with these results, in order —
    /// a body or an error per read; once the queue is empty the
    /// plain canned response (if any) answers. Lets a test model
    /// one URL answering differently at different points in a
    /// check, where the public and authenticated routes share
    /// one URL.
    pub(crate) fn with_get_result_sequence(
        self,
        url: &str,
        results: &[Result<&str, ErrorKind>],
    ) -> Self {
        self.get_result_sequences.lock().unwrap().insert(
            url.to_string(),
            results
                .iter()
                .map(|r| r.map(|body| body.to_string()))
                .collect(),
        );
        self
    }

    /// The signal-carrying twin of `with_get_result_sequence`:
    /// successive reads answer bodies or errors carrying a
    /// `Retry-After` signal, so a throttled secondary read can
    /// be modelled after a successful primary read.
    pub(crate) fn with_get_signal_result_sequence(
        self,
        url: &str,
        results: &[Result<&str, (ErrorKind, RetryAfterSignal)>],
    ) -> Self {
        self.get_signal_result_sequences.lock().unwrap().insert(
            url.to_string(),
            results
                .iter()
                .map(|r| r.map(|body| body.to_string()))
                .collect(),
        );
        self
    }

    /// Answer the next byte GETs of `url` with these errors, in order;
    /// once the queue is empty the canned `get_bytes` body answers.
    /// The byte twin of `with_get_error_sequence`: lets a test model
    /// a download that does not exist yet and then appears (a
    /// download-on-demand binary fetched after the versions listing
    /// warms it).
    pub(crate) fn with_get_bytes_error_sequence(self, url: &str, kinds: &[ErrorKind]) -> Self {
        self.get_bytes_error_sequences
            .lock()
            .unwrap()
            .insert(url.to_string(), kinds.iter().copied().collect());
        self
    }

    /// Answer byte GETs of `url` with the transport's over-cap
    /// rejection: the response body exceeds the `MAX_BODY_BYTES`
    /// limit. Models a body the real transport refuses, so a caller
    /// that falls back to streaming can be tested without serving a
    /// 100 MiB body.
    #[cfg(unix)]
    pub(crate) fn with_get_bytes_cap_error(self, url: &str) -> Self {
        self.get_bytes_cap_errors
            .lock()
            .unwrap()
            .insert(url.to_string());
        self
    }

    /// Answer streamed downloads of `url` with `body`: the bytes the
    /// fake writes to the destination file.
    pub(crate) fn with_get_to_file(self, url: &str, body: &[u8]) -> Self {
        self.get_to_file
            .lock()
            .unwrap()
            .insert(url.to_string(), body.to_vec());
        self
    }

    /// Answer streamed downloads of `url` with this error after
    /// writing `body` first: models a stream that fails mid-download,
    /// leaving a partial file for the caller to delete. An
    /// `AlreadyExists` error writes nothing: a server 409 never
    /// creates the file.
    #[cfg(unix)]
    pub(crate) fn with_get_to_file_error_after_write(
        self,
        url: &str,
        body: &[u8],
        kind: ErrorKind,
    ) -> Self {
        self.get_to_file_error_writes
            .lock()
            .unwrap()
            .insert(url.to_string(), body.to_vec());
        self.get_to_file_errors
            .lock()
            .unwrap()
            .insert(url.to_string(), kind);
        self
    }

    /// Answer the next streamed downloads of `url` with these errors,
    /// in order; once the queue is empty the canned `get_to_file` body
    /// answers. The streamed twin of `with_get_bytes_error_sequence`.
    /// An `AlreadyExists` entry models a temp-name collision: the
    /// destination is created, as if another downloader won the name
    /// between the name allocation and this open, and the error is
    /// returned. The caller retries with the next name and must not
    /// delete a file it did not create. One file per entry: the queue
    /// is popped, so a retry never recreates it.
    pub(crate) fn with_get_to_file_error_sequence(self, url: &str, kinds: &[ErrorKind]) -> Self {
        self.get_to_file_error_sequences
            .lock()
            .unwrap()
            .insert(url.to_string(), kinds.iter().copied().collect());
        self
    }

    /// Answer capped streamed downloads of `url` with the
    /// transport's cap refusal: models a body over the caller's
    /// cap, so a caller enforcing a multi-gigabyte cap can be
    /// tested without serving a multi-gigabyte body. The
    /// streamed twin of `with_get_bytes_cap_error`.
    pub(crate) fn with_get_to_file_cap_error(self, url: &str) -> Self {
        self.get_to_file_cap_errors
            .lock()
            .unwrap()
            .insert(url.to_string());
        self
    }

    /// Answer mirror downloads of `url` with `body`: the bytes the
    /// fake writes to the destination file. The mirror twin of
    /// `with_get_to_file`, for the single-shot redirect-following
    /// mirror download.
    pub(crate) fn with_mirror_file(self, url: &str, body: &[u8]) -> Self {
        self.mirror_files
            .lock()
            .unwrap()
            .insert(url.to_string(), body.to_vec());
        self
    }

    /// Answer mirror downloads of `url` with a redirect to
    /// `location`: the fake follows it through the same
    /// redirect-resolution as the real client, so a test can model
    /// the 302 a download mirror answers with.
    #[cfg(unix)]
    pub(crate) fn with_mirror_redirect(self, url: &str, location: &str) -> Self {
        self.mirror_redirects
            .lock()
            .unwrap()
            .insert(url.to_string(), location.to_string());
        self
    }

    /// Answer mirror downloads of `url` with this error: models a
    /// mirror 404, 5xx, or transport failure, answered once — the
    /// mirror download never retries, so the error is returned at
    /// once.
    pub(crate) fn with_mirror_error(self, url: &str, kind: ErrorKind) -> Self {
        self.mirror_errors
            .lock()
            .unwrap()
            .insert(url.to_string(), kind);
        self
    }

    /// Answer mirror downloads of `url` with this error after
    /// writing `body` first: models a mirror stream that fails
    /// mid-download, leaving a partial file for the caller to
    /// delete. The mirror twin of
    /// `with_get_to_file_error_after_write`.
    #[cfg(unix)]
    pub(crate) fn with_mirror_error_after_write(
        self,
        url: &str,
        body: &[u8],
        kind: ErrorKind,
    ) -> Self {
        self.mirror_error_writes
            .lock()
            .unwrap()
            .insert(url.to_string(), body.to_vec());
        self.mirror_errors
            .lock()
            .unwrap()
            .insert(url.to_string(), kind);
        self
    }

    pub(crate) fn with_post_error(self, url: &str, kind: ErrorKind) -> Self {
        self.post_errors
            .lock()
            .unwrap()
            .insert(url.to_string(), VecDeque::from([kind]));
        self
    }

    /// Answer POSTs of `url` with this error carrying this HTTP
    /// status: lets a test model a 401 and a 403 separately — both
    /// map to `AuthFailed`, so the kind alone cannot tell them
    /// apart, and the status rides on the error for the caller
    /// to match on.
    pub(crate) fn with_post_error_status(self, url: &str, kind: ErrorKind, status: u16) -> Self {
        self.post_error_statuses
            .lock()
            .unwrap()
            .insert(url.to_string(), VecDeque::from([(kind, status)]));
        self
    }

    /// Answer POSTs of `url` with this status error carrying
    /// the may-have-applied signal: the shape an ambiguous
    /// unsigned mutation returns.
    pub(crate) fn with_post_error_status_may_have_applied(
        self,
        url: &str,
        kind: ErrorKind,
        status: u16,
    ) -> Self {
        self.post_error_may_have_applied
            .lock()
            .unwrap()
            .insert(url.to_string());
        self.with_post_error_status(url, kind, status)
    }

    /// Answer the next POSTs to `url` with these status errors,
    /// in order; once the queue is empty the canned `posts`
    /// body answers.
    pub(crate) fn with_post_error_status_sequence(
        self,
        url: &str,
        errors: &[(ErrorKind, u16)],
    ) -> Self {
        self.post_error_statuses
            .lock()
            .unwrap()
            .insert(url.to_string(), errors.iter().copied().collect());
        self
    }

    /// Answer POSTs of `url` with this error and message: lets a
    /// test model an error the verdict reads by substring (a 404
    /// carrying the server's diagnosis). The POST twin of
    /// `with_get_error_text`, with the same canned status
    /// contract; `with_post_error_text_status` overrides it.
    pub(crate) fn with_post_error_text(self, url: &str, kind: ErrorKind, message: &str) -> Self {
        self.post_error_texts
            .lock()
            .unwrap()
            .insert(url.to_string(), (kind, message.to_string(), None));
        self
    }

    /// Answer POSTs of `url` with this error, message, and HTTP
    /// status: lets a test model the transport's shape, where the
    /// status rides on the error as a typed datum beside the
    /// server's diagnosis in the message.
    pub(crate) fn with_post_error_text_status(
        self,
        url: &str,
        kind: ErrorKind,
        message: &str,
        status: u16,
    ) -> Self {
        self.post_error_texts
            .lock()
            .unwrap()
            .insert(url.to_string(), (kind, message.to_string(), Some(status)));
        self
    }

    /// Answer POSTs of `url` with this error carrying a named
    /// `Retry-After` wait: lets a test model a 503 that tells
    /// the caller how long to wait before re-issuing.
    pub(crate) fn with_post_error_retry_after(
        self,
        url: &str,
        kind: ErrorKind,
        wait: std::time::Duration,
    ) -> Self {
        self.with_post_error_retry_after_signal(url, kind, RetryAfterSignal::Wait(wait))
    }

    /// Answer POSTs of `url` with this error carrying this
    /// `Retry-After` signal: lets a test model a 503 whose
    /// header is present but unusable (HTTP-date form).
    pub(crate) fn with_post_error_retry_after_signal(
        self,
        url: &str,
        kind: ErrorKind,
        signal: RetryAfterSignal,
    ) -> Self {
        self.post_error_retry_afters
            .lock()
            .unwrap()
            .insert(url.to_string(), (kind, signal));
        self
    }

    /// Answer the next POSTs of `url` with these signal-carrying
    /// errors, in order; once the queue is empty the canned
    /// `posts` body answers. Combines with the status sequence.
    pub(crate) fn with_post_error_retry_after_sequence(
        self,
        url: &str,
        errors: &[(ErrorKind, RetryAfterSignal)],
    ) -> Self {
        self.post_error_retry_after_sequences
            .lock()
            .unwrap()
            .insert(url.to_string(), errors.iter().copied().collect());
        self
    }

    /// Answer the next POSTs to `url` with these errors, in order;
    /// once the queue is empty the canned `posts` body answers.
    /// The POST twin of `with_put_error_sequence`: lets a test
    /// model a backend that is not ready yet and then catches up.
    pub(crate) fn with_post_error_sequence(self, url: &str, kinds: &[ErrorKind]) -> Self {
        self.post_errors
            .lock()
            .unwrap()
            .insert(url.to_string(), kinds.iter().copied().collect());
        self
    }

    pub(crate) fn with_post(self, url: &str, body: &str) -> Self {
        self.posts
            .lock()
            .unwrap()
            .insert(url.to_string(), body.to_string());
        self
    }

    /// Answer successive POSTs of `url` with `bodies` in order;
    /// once the queue is empty, the plain canned response (if any)
    /// answers. Lets a test model a multi-pass exchange on one URL
    /// (a validate pass that reports missing files, then a clean
    /// re-validate after the stage).
    pub(crate) fn with_post_sequence(self, url: &str, bodies: &[&str]) -> Self {
        self.post_sequences.lock().unwrap().insert(
            url.to_string(),
            bodies.iter().map(|body| body.to_string()).collect(),
        );
        self
    }

    /// Run `hook` after recording each POST of `url`, before
    /// answering it. The hook mutates the fixture mid-exchange —
    /// a restage between the validate pass and the retry PUT, for
    /// instance — so the test can tell a snapshot read from a
    /// live read at the PUT. The hook runs on the calling thread
    /// with no fake lock held; it must not call back into the
    /// fake. Registration takes `&self` so a test can register
    /// after the checkout exists, when the fixture path is known.
    pub(crate) fn add_post_hook(&self, url: &str, hook: Box<dyn Fn() + Send + Sync>) {
        self.post_hooks
            .lock()
            .unwrap()
            .insert(url.to_string(), std::sync::Arc::from(hook));
    }

    pub(crate) fn with_patch(self, url: &str, body: &str) -> Self {
        self.patches
            .lock()
            .unwrap()
            .insert(url.to_string(), body.to_string());
        self
    }

    pub(crate) fn with_patch_error(self, url: &str, kind: ErrorKind) -> Self {
        self.patch_errors
            .lock()
            .unwrap()
            .insert(url.to_string(), VecDeque::from([kind]));
        self
    }

    pub(crate) fn with_delete(self, url: &str, body: &str) -> Self {
        self.deletes
            .lock()
            .unwrap()
            .insert(url.to_string(), body.to_string());
        self
    }

    pub(crate) fn with_delete_error(self, url: &str, kind: ErrorKind) -> Self {
        self.delete_errors
            .lock()
            .unwrap()
            .insert(url.to_string(), kind);
        self
    }

    /// Answer the next DELETE requests to `url` with these errors, in
    /// order; once the queue is empty the canned `deletes` body
    /// answers. The DELETE twin of `with_post_error_sequence`:
    /// lets a test model a backend move that answers a
    /// transient 500 and then catches up.
    pub(crate) fn with_delete_error_sequence(self, url: &str, kinds: &[ErrorKind]) -> Self {
        self.delete_error_sequences
            .lock()
            .unwrap()
            .insert(url.to_string(), kinds.iter().copied().collect());
        self
    }

    /// Answer DELETE requests of `url` with this error carrying this
    /// HTTP status: the DELETE twin of
    /// `with_post_error_status` — lets a test model a 410 and a
    /// 404 separately, both `NotFound` by kind.
    pub(crate) fn with_delete_error_status(self, url: &str, kind: ErrorKind, status: u16) -> Self {
        self.delete_error_statuses
            .lock()
            .unwrap()
            .insert(url.to_string(), VecDeque::from([(kind, status)]));
        self
    }

    /// Answer DELETE requests of `url` with this status error carrying
    /// the may-have-applied signal: the DELETE twin of
    /// `with_post_error_status_may_have_applied`.
    pub(crate) fn with_delete_error_status_may_have_applied(
        self,
        url: &str,
        kind: ErrorKind,
        status: u16,
    ) -> Self {
        self.delete_error_may_have_applied
            .lock()
            .unwrap()
            .insert(url.to_string());
        self.with_delete_error_status(url, kind, status)
    }

    /// Answer the next DELETE requests to `url` with these status
    /// errors, in order; once the queue is empty the canned
    /// `deletes` body answers. The DELETE twin of
    /// `with_post_error_status_sequence`.
    pub(crate) fn with_delete_error_status_sequence(
        self,
        url: &str,
        errors: &[(ErrorKind, u16)],
    ) -> Self {
        self.delete_error_statuses
            .lock()
            .unwrap()
            .insert(url.to_string(), errors.iter().copied().collect());
        self
    }

    /// Answer DELETE requests of `url` with this error carrying a named
    /// `Retry-After` wait: the DELETE twin of
    /// `with_post_error_retry_after`.
    pub(crate) fn with_delete_error_retry_after(
        self,
        url: &str,
        kind: ErrorKind,
        wait: std::time::Duration,
    ) -> Self {
        self.with_delete_error_retry_after_signal(url, kind, RetryAfterSignal::Wait(wait))
    }

    /// Answer DELETE requests of `url` with this error carrying this
    /// `Retry-After` signal: the DELETE twin of
    /// `with_post_error_retry_after_signal`.
    pub(crate) fn with_delete_error_retry_after_signal(
        self,
        url: &str,
        kind: ErrorKind,
        signal: RetryAfterSignal,
    ) -> Self {
        self.delete_error_retry_afters
            .lock()
            .unwrap()
            .insert(url.to_string(), (kind, signal));
        self
    }

    /// Answer the next DELETE requests of `url` with these
    /// signal-carrying errors, in order; once the queue is
    /// empty the canned `deletes` body answers. The DELETE
    /// twin of `with_post_error_retry_after_sequence`.
    pub(crate) fn with_delete_error_retry_after_sequence(
        self,
        url: &str,
        errors: &[(ErrorKind, RetryAfterSignal)],
    ) -> Self {
        self.delete_error_retry_after_sequences
            .lock()
            .unwrap()
            .insert(url.to_string(), errors.iter().copied().collect());
        self
    }

    pub(crate) fn with_put(self, url: &str, body: &str) -> Self {
        self.puts
            .lock()
            .unwrap()
            .insert(url.to_string(), body.to_string());
        self
    }

    /// Answer the next PUTs to `url` with these errors, in order;
    /// once the queue is empty the canned `puts` body answers.
    /// Lets a test model a backend that is not ready yet and then
    /// catches up, instead of a single static answer.
    /// Answer a byte PUT of `url` with `body` (the revision
    /// document the server returns after storing the file).
    pub(crate) fn with_put_bytes(self, url: &str, body: &str) -> Self {
        self.put_bytes
            .lock()
            .unwrap()
            .insert(url.to_string(), body.to_string());
        self
    }

    /// Run `hook` after recording each byte PUT of `url`, before
    /// answering it. The hook mutates the fixture mid-exchange —
    /// a restage between two staged PUTs, for instance — so the
    /// test can tell a snapshot read from a live read at the PUT.
    /// The hook runs on the calling thread with no fake lock held;
    /// it must not call back into the fake. Registration takes
    /// `&self` so a test can register after the checkout exists,
    /// when the fixture path is known.
    pub(crate) fn add_put_hook(&self, url: &str, hook: Box<dyn Fn() + Send + Sync>) {
        self.put_hooks
            .lock()
            .unwrap()
            .insert(url.to_string(), std::sync::Arc::from(hook));
    }

    /// Answer PUTs of `url` with this error carrying this
    /// `Retry-After` signal: lets a test model a registration
    /// wait the server throttles.
    pub(crate) fn with_put_error_retry_after_signal(
        self,
        url: &str,
        kind: ErrorKind,
        signal: RetryAfterSignal,
    ) -> Self {
        self.put_error_retry_afters
            .lock()
            .unwrap()
            .insert(url.to_string(), (kind, signal));
        self
    }

    pub(crate) fn with_put_error_sequence(self, url: &str, kinds: &[ErrorKind]) -> Self {
        self.put_errors
            .lock()
            .unwrap()
            .insert(url.to_string(), kinds.iter().copied().collect());
        self
    }

    pub(crate) fn get_calls(&self) -> Vec<(String, bool)> {
        self.get_calls.lock().unwrap().clone()
    }

    /// The whole-file GET calls in call order, text and byte
    /// reads together: a test pinning an operation's request
    /// sequence or count asserts here, whichever read shape a
    /// file arrives through. Capped, streamed, and mirror reads
    /// record separately and are not included.
    pub(crate) fn whole_file_get_calls(&self) -> Vec<(String, bool)> {
        self.whole_file_get_calls.lock().unwrap().clone()
    }

    /// The `get_with_headers` calls in order: (url, headers). A
    /// test that a JSON fetch identifies itself asserts here.
    pub(crate) fn get_with_headers_calls(&self) -> Vec<HeaderCall> {
        self.get_with_headers_calls.lock().unwrap().clone()
    }

    /// The Bearer token each GET carried, in call order: (url,
    /// token). The `bool` in `get_calls` only says whether any
    /// auth was sent, so a test that two instances send different
    /// tokens asserts here — `None` when the call carried no
    /// Bearer token. Test-only fake values, never real secrets.
    pub(crate) fn get_bearer_tokens(&self) -> Vec<(String, Option<String>)> {
        self.get_bearer_tokens.lock().unwrap().clone()
    }

    pub(crate) fn get_bytes_calls(&self) -> Vec<(String, bool)> {
        self.get_bytes_calls.lock().unwrap().clone()
    }

    /// The plain capped byte reads in order: URL, cap, authed.
    pub(crate) fn get_bytes_capped_calls(&self) -> Vec<(String, usize, bool)> {
        self.get_bytes_capped_calls.lock().unwrap().clone()
    }

    /// The designated recovery requests in order, by URL.
    pub(crate) fn recovery_calls(&self) -> Vec<String> {
        self.recovery_calls.lock().unwrap().clone()
    }

    pub(crate) fn get_bytes_with_headers_calls(&self) -> Vec<CappedBytesCall> {
        self.get_bytes_with_headers_calls.lock().unwrap().clone()
    }

    /// The most `get_bytes` calls in flight at once so far.
    pub(crate) fn max_concurrent_get_bytes(&self) -> usize {
        self.get_bytes_max_in_flight.load(Ordering::SeqCst)
    }

    pub(crate) fn get_to_file_calls(&self) -> Vec<(String, bool)> {
        self.get_to_file_calls.lock().unwrap().clone()
    }

    /// The capped streamed downloads in order: URL, cap, authed.
    pub(crate) fn get_to_file_capped_calls(&self) -> Vec<(String, u64, bool)> {
        self.get_to_file_capped_calls.lock().unwrap().clone()
    }

    /// The mirror downloads in order (url, authed): one entry per
    /// hop, so a test can assert a redirect was followed (two
    /// entries) or a dead mirror was tried once (one entry).
    pub(crate) fn mirror_calls(&self) -> Vec<(String, bool)> {
        self.mirror_calls.lock().unwrap().clone()
    }

    pub(crate) fn post_calls(&self) -> Vec<(String, String, bool)> {
        self.post_calls.lock().unwrap().clone()
    }

    pub(crate) fn delete_calls(&self) -> Vec<(String, bool)> {
        self.delete_calls.lock().unwrap().clone()
    }

    pub(crate) fn delete_json_calls(&self) -> Vec<(String, String, bool)> {
        self.delete_json_calls.lock().unwrap().clone()
    }

    pub(crate) fn delete_xml_calls(&self) -> Vec<(String, String, bool)> {
        self.delete_xml_calls.lock().unwrap().clone()
    }

    pub(crate) fn patch_calls(&self) -> Vec<(String, String, bool)> {
        self.patch_calls.lock().unwrap().clone()
    }

    /// The mutation calls in order (method, url): POST, PATCH,
    /// PUT and DELETE all record here, so a test can assert one
    /// mutation happened before another - the decline comment
    /// before the close PATCH, for instance.
    pub(crate) fn mutation_calls(&self) -> Vec<(String, String)> {
        self.mutation_calls.lock().unwrap().clone()
    }

    pub(crate) fn put_calls(&self) -> Vec<(String, String, bool)> {
        self.put_calls.lock().unwrap().clone()
    }

    pub(crate) fn put_bytes_calls(&self) -> Vec<(String, Vec<u8>, bool)> {
        self.put_bytes_calls.lock().unwrap().clone()
    }

    fn patch(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // Fixtures do not distinguish content types: the transport
        // tests in `http.rs` assert the header PATCH sends.
        let authed = !matches!(credentials, Credentials::None);
        self.patch_calls
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_string(), authed));
        self.mutation_calls
            .lock()
            .unwrap()
            .push(("PATCH".to_string(), url.to_string()));
        if let Some(kind) = self
            .patch_errors
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front())
        {
            return Err(canned_error(kind, format!("canned PATCH error for {url}")));
        }
        self.patches
            .lock()
            .unwrap()
            .get(url)
            .cloned()
            .ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::NetworkError,
                    format!("no canned PATCH response for {url}"),
                )
            })
    }
}

/// Decrements a counter when it drops: the `get_bytes` in-flight
/// count, so an early error return cannot leak an increment.
struct InFlightGuard<'a>(&'a AtomicUsize);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A stream that stays open and silent: lets a test model a
/// feed that answers, then never sends an event. Reads block
/// for an hour before reporting end-of-stream, far past any
/// test deadline; the reader thread is never joined.
struct SilentReader;

impl std::io::Read for SilentReader {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        std::thread::sleep(std::time::Duration::from_secs(3600));
        Ok(0)
    }
}

impl std::io::BufRead for SilentReader {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        std::thread::sleep(std::time::Duration::from_secs(3600));
        Ok(&[])
    }

    fn consume(&mut self, _amt: usize) {}
}

impl FakeHttp {
    /// The canned sequence/error answer for `url`, if one is
    /// registered: the shared canned-response machinery every GET
    /// shape consumes, so a fixture modelling successive answers
    /// (a throttled poll, a sync record appearing) answers the
    /// same whichever read shape production uses for the URL.
    /// `None` means no sequence or canned error applies and the
    /// caller falls back to its static canned body.
    fn canned_get_sequence_or_error(&self, url: &str) -> Option<Result<String, GeectlError>> {
        if let Some(result) = self
            .get_signal_result_sequences
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front())
        {
            return Some(match result {
                Ok(body) => Ok(body),
                Err((kind, signal)) => {
                    Err(canned_error(kind, format!("canned GET error for {url}"))
                        .with_retry_after_signal(signal))
                }
            });
        }
        if let Some(result) = self
            .get_result_sequences
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front())
        {
            return Some(match result {
                Ok(body) => Ok(body),
                Err(kind) => Err(canned_error(kind, format!("canned GET error for {url}"))),
            });
        }
        if let Some(kind) = self
            .get_error_sequences
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front())
        {
            return Some(Err(canned_error(
                kind,
                format!("canned GET error for {url}"),
            )));
        }
        if let Some((kind, message, status)) =
            self.get_error_texts.lock().unwrap().get(url).cloned()
        {
            return Some(Err(canned_error_text(kind, message, status)));
        }
        // Status and Retry-After combine: a fixture registering
        // both models a throttled status answer, so neither map
        // shadows the other.
        let get_status = self.get_error_statuses.lock().unwrap().get(url).cloned();
        let get_signal = self
            .get_error_retry_afters
            .lock()
            .unwrap()
            .get(url)
            .copied();
        if get_status.is_some() || get_signal.is_some() {
            let kind = get_signal
                .map(|(kind, _)| kind)
                .or(get_status.map(|(kind, _)| kind))
                .unwrap();
            let mut err = canned_error(kind, format!("canned GET error for {url}"));
            if let Some((_, status)) = get_status {
                err = err.with_status(status);
            }
            if let Some((_, signal)) = get_signal {
                err = err.with_retry_after_signal(signal);
            }
            return Some(Err(err));
        }
        if let Some(kind) = self.get_errors.lock().unwrap().get(url).cloned() {
            return Some(Err(canned_error(
                kind,
                format!("canned GET error for {url}"),
            )));
        }
        if let Some(body) = self
            .get_sequences
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front())
        {
            return Some(Ok(body));
        }
        None
    }

    /// The streamed-download fake, capped or not: a canned body
    /// over the cap writes only the capped prefix and refuses
    /// with the typed kind, mirroring the transport's
    /// mid-stream bound; a URL canned with
    /// `with_get_to_file_cap_error` refuses the same way
    /// without a body to serve.
    fn get_to_file_capped_inner(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &std::path::Path,
        max_bytes: Option<u64>,
    ) -> Result<u64, GeectlError> {
        let authed = !matches!(credentials, Credentials::None);
        self.get_to_file_calls
            .lock()
            .unwrap()
            .push((url.to_string(), authed));
        if let Some(max_bytes) = max_bytes {
            self.get_to_file_capped_calls.lock().unwrap().push((
                url.to_string(),
                max_bytes,
                authed,
            ));
        }
        if let Some(kind) = self
            .get_to_file_error_sequences
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front())
        {
            if kind == ErrorKind::AlreadyExists {
                // A temp-name collision: the destination was created
                // by another downloader between the name allocation
                // and this open. The file is created once, by this
                // entry only, and left in place: the caller retries
                // with the next name and must not delete a file it
                // did not create.
                let _ = std::fs::File::options()
                    .write(true)
                    .create_new(true)
                    .open(path);
            }
            return Err(canned_error(kind, format!("canned GET error for {url}")));
        }
        if let Some(kind) = self.get_to_file_errors.lock().unwrap().get(url).cloned() {
            // A server 409 reports `AlreadyExists` without creating
            // the file: writing a partial first would make the caller
            // read the error as a temp-name collision and retry,
            // creating a fresh temp file on every attempt.
            let partial = if kind == ErrorKind::AlreadyExists {
                None
            } else {
                self.get_to_file_error_writes
                    .lock()
                    .unwrap()
                    .get(url)
                    .cloned()
            };
            if let Some(partial) = partial {
                // The partial file is created the way the real client
                // creates it: exclusively. A pre-existing destination
                // is an `AlreadyExists` error, not a truncation.
                let mut file = std::fs::File::options()
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .map_err(|e| {
                        let kind = if e.kind() == std::io::ErrorKind::AlreadyExists {
                            ErrorKind::AlreadyExists
                        } else {
                            ErrorKind::InternalError
                        };
                        GeectlError::new(
                            kind,
                            format!("cannot create download file {}: {e}", path.display()),
                        )
                    })?;
                std::io::Write::write_all(&mut file, &partial).map_err(|e| {
                    GeectlError::new(
                        ErrorKind::InternalError,
                        format!("cannot write download file {}: {e}", path.display()),
                    )
                })?;
            }
            return Err(canned_error(kind, format!("canned GET error for {url}")));
        }
        if max_bytes.is_some() && self.get_to_file_cap_errors.lock().unwrap().contains(url) {
            return Err(GeectlError::new(
                ErrorKind::ContentTooLarge,
                format!(
                    "download of {url} exceeds the {}-byte cap",
                    max_bytes.unwrap_or_default()
                ),
            ));
        }
        // One canned body per URL whichever shape reads it,
        // like `get_bytes_inner`: an explicit streamed can
        // wins, then the byte can, then the text can — so a
        // fixture canned for the buffered read keeps working
        // when the read streams to a file instead.
        let body = self
            .get_to_file
            .lock()
            .unwrap()
            .get(url)
            .cloned()
            .or_else(|| self.get_bytes.lock().unwrap().get(url).cloned())
            .or_else(|| {
                self.gets
                    .lock()
                    .unwrap()
                    .get(url)
                    .cloned()
                    .map(String::into_bytes)
            })
            .ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::NetworkError,
                    format!("no canned GET bytes response for {url}"),
                )
            })?;
        let over_cap = max_bytes.is_some_and(|cap| body.len() as u64 > cap);
        let body: &[u8] = match max_bytes {
            Some(cap) if over_cap => &body[..cap as usize],
            _ => &body,
        };
        let mut file = std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| {
                let kind = if e.kind() == std::io::ErrorKind::AlreadyExists {
                    ErrorKind::AlreadyExists
                } else {
                    ErrorKind::InternalError
                };
                GeectlError::new(
                    kind,
                    format!("cannot create download file {}: {e}", path.display()),
                )
            })?;
        std::io::Write::write_all(&mut file, body).map_err(|e| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot write download file {}: {e}", path.display()),
            )
        })?;
        if over_cap {
            return Err(GeectlError::new(
                ErrorKind::ContentTooLarge,
                format!(
                    "download of {url} exceeds the {}-byte cap",
                    max_bytes.unwrap_or_default()
                ),
            ));
        }
        Ok(body.len() as u64)
    }
}

impl FakeHttp {
    /// The shared byte read, whole or caller-capped: one canned
    /// body per URL whichever shape reads it, the cap enforced
    /// here mirroring the transport — a canned body over the
    /// cap, and a canned cap error on the capped shape, refuse
    /// with the typed kind; the whole read's cap error keeps
    /// the transport's `ServerError` shape.
    fn get_bytes_inner(
        &self,
        url: &str,
        credentials: &Credentials,
        max_bytes: Option<usize>,
    ) -> Result<Vec<u8>, GeectlError> {
        let authed = !matches!(credentials, Credentials::None);
        if let Some(max_bytes) = max_bytes {
            self.get_bytes_capped_calls
                .lock()
                .unwrap()
                .push((url.to_string(), max_bytes, authed));
        }
        self.get_bytes_calls
            .lock()
            .unwrap()
            .push((url.to_string(), authed));
        self.whole_file_get_calls
            .lock()
            .unwrap()
            .push((url.to_string(), authed));
        let in_flight = self.get_bytes_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.get_bytes_max_in_flight
            .fetch_max(in_flight, Ordering::SeqCst);
        let _guard = InFlightGuard(&self.get_bytes_in_flight);
        if !self.get_bytes_delay.is_zero() {
            std::thread::sleep(self.get_bytes_delay);
        }
        if self.get_bytes_cap_errors.lock().unwrap().contains(url) {
            return Err(match max_bytes {
                Some(max_bytes) => GeectlError::new(
                    ErrorKind::ContentTooLarge,
                    format!("response body exceeds the {max_bytes}-byte limit"),
                ),
                None => GeectlError::new(
                    ErrorKind::ServerError,
                    format!("response body exceeds the {MAX_BODY_BYTES}-byte limit"),
                ),
            });
        }
        if let Some(kind) = self
            .get_bytes_error_sequences
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front())
        {
            return Err(canned_error(kind, format!("canned GET error for {url}")));
        }
        // A canned sequence or error for the URL answers here
        // too: one canned response per URL, whichever GET shape
        // reads it, so a poll fixture canned as text answers the
        // byte read a file now arrives through.
        if let Some(result) = self.canned_get_sequence_or_error(url) {
            return result
                .map(String::into_bytes)
                .and_then(|bytes| Self::enforce_byte_cap(bytes, max_bytes));
        }
        if let Some(bytes) = self.get_bytes.lock().unwrap().get(url).cloned() {
            return Self::enforce_byte_cap(bytes, max_bytes);
        }
        // A canned string body is the same response: the byte read
        // returns its bytes, so a test that cans a `.spec` or
        // `.changes` read as text keeps working now that the file
        // reads decode from bytes. Explicit byte cans win.
        if let Some(body) = self.gets.lock().unwrap().get(url).cloned() {
            return Self::enforce_byte_cap(body.into_bytes(), max_bytes);
        }
        Err(GeectlError::new(
            ErrorKind::NetworkError,
            format!("no canned GET bytes response for {url}"),
        ))
    }

    /// Refuse a canned body over the caller cap with the typed
    /// kind, mirroring the transport's capped read.
    fn enforce_byte_cap(bytes: Vec<u8>, max_bytes: Option<usize>) -> Result<Vec<u8>, GeectlError> {
        if let Some(max_bytes) = max_bytes
            && bytes.len() > max_bytes
        {
            return Err(GeectlError::new(
                ErrorKind::ContentTooLarge,
                format!("response body exceeds the {max_bytes}-byte limit"),
            ));
        }
        Ok(bytes)
    }
}

impl HttpClient for FakeHttp {
    fn get(&self, url: &str) -> Result<String, GeectlError> {
        self.get_with(url, &Credentials::None)
    }

    fn get_with(&self, url: &str, credentials: &Credentials) -> Result<String, GeectlError> {
        let authed = !matches!(credentials, Credentials::None);
        self.get_calls
            .lock()
            .unwrap()
            .push((url.to_string(), authed));
        self.whole_file_get_calls
            .lock()
            .unwrap()
            .push((url.to_string(), authed));
        let bearer = match credentials {
            Credentials::Bearer { token } => Some(token.expose().to_string()),
            _ => None,
        };
        self.get_bearer_tokens
            .lock()
            .unwrap()
            .push((url.to_string(), bearer));
        if let Some(result) = self.canned_get_sequence_or_error(url) {
            return result;
        }
        self.gets.lock().unwrap().get(url).cloned().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::NetworkError,
                format!("no canned GET response for {url}"),
            )
        })
    }

    fn get_with_recovery(
        &self,
        url: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        self.recovery_calls.lock().unwrap().push(url.to_string());
        self.get_with(url, credentials)
    }

    fn get_with_headers(&self, url: &str, headers: &[(&str, &str)]) -> Result<String, GeectlError> {
        self.get_with_headers_calls.lock().unwrap().push((
            url.to_string(),
            headers
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        ));
        self.get(url)
    }
    fn get_event_stream(
        &self,
        url: &str,
        open_timeout: std::time::Duration,
    ) -> Result<Box<dyn std::io::BufRead + Send>, GeectlError> {
        let _ = url;
        self.event_stream_opens.fetch_add(1, Ordering::SeqCst);
        // A stalled open fails with a timeout, as the real
        // client's bounded open does — the wait polls instead of
        // hanging on the feed.
        if self.event_stream_delay > open_timeout {
            return Err(GeectlError::new(
                ErrorKind::Timeout,
                format!("event feed did not answer within {open_timeout:?}"),
            ));
        }
        if !self.event_stream_delay.is_zero() {
            std::thread::sleep(self.event_stream_delay);
        }
        if self.event_stream_silent {
            return Ok(Box::new(SilentReader));
        }
        let body = self
            .event_stream_sequence
            .lock()
            .unwrap()
            .pop_front()
            .or_else(|| self.event_stream.lock().unwrap().clone());
        match body {
            Some(body) => Ok(Box::new(std::io::Cursor::new(body.into_bytes()))),
            None => Err(GeectlError::new(
                ErrorKind::InternalError,
                "this HTTP client cannot stream an event feed",
            )),
        }
    }

    fn get_bytes(&self, url: &str, credentials: &Credentials) -> Result<Vec<u8>, GeectlError> {
        self.get_bytes_inner(url, credentials, None)
    }

    fn get_bytes_capped(
        &self,
        url: &str,
        credentials: &Credentials,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        self.get_bytes_inner(url, credentials, Some(max_bytes))
    }

    fn get_bytes_recovery(
        &self,
        url: &str,
        credentials: &Credentials,
    ) -> Result<Vec<u8>, GeectlError> {
        self.recovery_calls.lock().unwrap().push(url.to_string());
        self.get_bytes_inner(url, credentials, None)
    }

    fn get_bytes_capped_recovery(
        &self,
        url: &str,
        credentials: &Credentials,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        self.recovery_calls.lock().unwrap().push(url.to_string());
        self.get_bytes_inner(url, credentials, Some(max_bytes))
    }

    fn get_bytes_with_headers(
        &self,
        url: &str,
        credentials: &Credentials,
        headers: &[(&str, &str)],
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        self.get_bytes_with_headers_calls.lock().unwrap().push((
            url.to_string(),
            headers
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
            max_bytes,
            !matches!(credentials, Credentials::None),
        ));
        // A canned error wins over a canned body, as on `get_bytes`:
        // the capped read must not bypass an error a test canned for
        // the URL.
        if let Some(kind) = self
            .get_bytes_error_sequences
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front())
        {
            return Err(canned_error(kind, format!("canned GET error for {url}")));
        }
        if let Some(kind) = self.get_errors.lock().unwrap().get(url).cloned() {
            return Err(canned_error(kind, format!("canned GET error for {url}")));
        }
        // The canned byte read answers from the same map as
        // `get_bytes`: one canned body per URL, so a test that cans
        // a file read keeps working for the capped read too. The
        // cap is enforced here, mirroring the transport: a canned
        // body over the cap refuses with the typed kind.
        let bytes = if let Some(bytes) = self.get_bytes.lock().unwrap().get(url).cloned() {
            bytes
        } else if let Some(body) = self.gets.lock().unwrap().get(url).cloned() {
            body.into_bytes()
        } else {
            return Err(GeectlError::new(
                ErrorKind::NetworkError,
                format!("no canned GET bytes response for {url}"),
            ));
        };
        if bytes.len() > max_bytes {
            return Err(GeectlError::new(
                ErrorKind::ContentTooLarge,
                format!("response body exceeds the {max_bytes}-byte limit"),
            ));
        }
        Ok(bytes)
    }

    fn get_to_file(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &std::path::Path,
    ) -> Result<u64, GeectlError> {
        self.get_to_file_capped_inner(url, credentials, path, None)
    }

    fn get_to_file_capped(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &std::path::Path,
        max_bytes: u64,
    ) -> Result<u64, GeectlError> {
        self.get_to_file_capped_inner(url, credentials, path, Some(max_bytes))
    }

    fn get_to_file_recovery(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &std::path::Path,
    ) -> Result<u64, GeectlError> {
        self.recovery_calls.lock().unwrap().push(url.to_string());
        self.get_to_file_capped_inner(url, credentials, path, None)
    }

    fn get_to_file_capped_recovery(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &std::path::Path,
        max_bytes: u64,
    ) -> Result<u64, GeectlError> {
        self.recovery_calls.lock().unwrap().push(url.to_string());
        self.get_to_file_capped_inner(url, credentials, path, Some(max_bytes))
    }

    fn get_to_file_mirror(
        &self,
        url: &str,
        credentials: &Credentials,
        path: &std::path::Path,
        max_bytes: u64,
    ) -> Result<u64, GeectlError> {
        // The redirect chain runs through the same
        // `follow_mirror_redirects` as the real client, so a canned
        // redirect is resolved by the same rules (same scheme, no
        // userinfo, query, or fragment) and the same hop limit.
        // Each hop records its call, like `get_to_file` — and like
        // the real client, only the first hop records credentials.
        let mut first_hop = true;
        follow_mirror_redirects(url, |current| {
            let authed = if first_hop {
                first_hop = false;
                !matches!(credentials, Credentials::None)
            } else {
                false
            };
            self.mirror_calls
                .lock()
                .unwrap()
                .push((current.to_string(), authed));
            if let Some(kind) = self.mirror_errors.lock().unwrap().get(current).copied() {
                if let Some(partial) = self
                    .mirror_error_writes
                    .lock()
                    .unwrap()
                    .get(current)
                    .cloned()
                {
                    // A stream that fails mid-download leaves a
                    // partial file for the caller to delete, like
                    // the real client: created exclusively, so a
                    // pre-existing destination is an error, not a
                    // truncation.
                    let mut file = std::fs::File::options()
                        .write(true)
                        .create_new(true)
                        .open(path)
                        .map_err(|e| {
                            let kind = if e.kind() == std::io::ErrorKind::AlreadyExists {
                                ErrorKind::AlreadyExists
                            } else {
                                ErrorKind::InternalError
                            };
                            GeectlError::new(
                                kind,
                                format!("cannot create download file {}: {e}", path.display()),
                            )
                        })?;
                    std::io::Write::write_all(&mut file, &partial).map_err(|e| {
                        GeectlError::new(
                            ErrorKind::InternalError,
                            format!("cannot write download file {}: {e}", path.display()),
                        )
                    })?;
                }
                return Err(canned_error(
                    kind,
                    format!("canned mirror error for {current}"),
                ));
            }
            if let Some(location) = self.mirror_redirects.lock().unwrap().get(current).cloned() {
                return Ok(MirrorHop::Redirect(location));
            }
            let body = self
                .mirror_files
                .lock()
                .unwrap()
                .get(current)
                .cloned()
                .ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::NetworkError,
                        format!("no canned mirror response for {current}"),
                    )
                })?;
            if body.len() as u64 > max_bytes {
                return Err(GeectlError::new(
                    ErrorKind::ContentTooLarge,
                    format!("mirror download of {current} exceeds the {max_bytes}-byte cap"),
                ));
            }
            let mut file = std::fs::File::options()
                .write(true)
                .create_new(true)
                .open(path)
                .map_err(|e| {
                    let kind = if e.kind() == std::io::ErrorKind::AlreadyExists {
                        ErrorKind::AlreadyExists
                    } else {
                        ErrorKind::InternalError
                    };
                    GeectlError::new(
                        kind,
                        format!("cannot create download file {}: {e}", path.display()),
                    )
                })?;
            std::io::Write::write_all(&mut file, &body).map_err(|e| {
                GeectlError::new(
                    ErrorKind::InternalError,
                    format!("cannot write download file {}: {e}", path.display()),
                )
            })?;
            Ok(MirrorHop::Downloaded(body.len() as u64))
        })
    }

    fn post(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        let authed = !matches!(credentials, Credentials::None);
        self.post_calls
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_string(), authed));
        self.mutation_calls
            .lock()
            .unwrap()
            .push(("POST".to_string(), url.to_string()));
        // A registered hook mutates the fixture mid-exchange; it
        // runs with no fake lock held (the Arc is cloned out
        // first), so it cannot deadlock on the fake's mutexes.
        let hook = self.post_hooks.lock().unwrap().get(url).cloned();
        if let Some(hook) = hook {
            hook();
        }
        if let Some((kind, message, status)) =
            self.post_error_texts.lock().unwrap().get(url).cloned()
        {
            return Err(canned_error_text(kind, message, status));
        }
        // Status and Retry-After combine, as on the GET side.
        let post_signal = self
            .post_error_retry_after_sequences
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front())
            .or_else(|| {
                self.post_error_retry_afters
                    .lock()
                    .unwrap()
                    .get(url)
                    .copied()
            });
        let post_status = self
            .post_error_statuses
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front());
        if post_status.is_some() || post_signal.is_some() {
            let kind = post_signal
                .map(|(kind, _)| kind)
                .or(post_status.map(|(kind, _)| kind))
                .unwrap();
            let mut err = canned_error(kind, format!("canned POST error for {url}"));
            if let Some((_, status)) = post_status {
                err = err.with_status(status);
            }
            if let Some((_, signal)) = post_signal {
                err = err.with_retry_after_signal(signal);
            }
            if self
                .post_error_may_have_applied
                .lock()
                .unwrap()
                .contains(url)
            {
                err = err.with_may_have_applied();
            }
            return Err(err);
        }
        if let Some(kind) = self
            .post_errors
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front())
        {
            return Err(canned_error(kind, format!("canned POST error for {url}")));
        }
        if let Some(body) = self
            .post_sequences
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front())
        {
            return Ok(body);
        }
        self.posts.lock().unwrap().get(url).cloned().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::NetworkError,
                format!("no canned POST response for {url}"),
            )
        })
    }

    fn post_json(&self, url: &str, body: &str) -> Result<String, GeectlError> {
        // The fake has no auth seam, so post_json resolves to no
        // credentials — the same delegation as post_text. Fixtures
        // do not distinguish content types: the transport tests in
        // `http.rs` assert the header each method sends.
        self.post(url, body, &Credentials::None)
    }

    fn post_json_with(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // The explicit-credentials twin of post_json: the recorded
        // call carries whether the caller authenticated, so a test
        // can assert the fork POST went out as the client's Bearer
        // instead of as no credentials at all.
        self.post(url, body, credentials)
    }

    fn put_json_with(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // Fixtures do not distinguish content types: the transport
        // tests in `http.rs` assert the header each method sends.
        // The recorded PUT call carries the body, so a test can
        // assert the collaborator PUT carried the permission.
        self.put(url, body, credentials)
    }

    fn patch_json_with(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // Fixtures do not distinguish content types: the transport
        // tests in `http.rs` assert the header each method sends.
        // The recorded PATCH call carries the body, so a test can
        // assert the close PATCH carried the state.
        self.patch(url, body, credentials)
    }

    fn post_text(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // Fixtures do not distinguish content types: the transport
        // tests in `http.rs` assert the header each method sends.
        self.post(url, body, credentials)
    }

    fn delete(&self, url: &str, credentials: &Credentials) -> Result<String, GeectlError> {
        let authed = !matches!(credentials, Credentials::None);
        self.delete_calls
            .lock()
            .unwrap()
            .push((url.to_string(), authed));
        self.mutation_calls
            .lock()
            .unwrap()
            .push(("DELETE".to_string(), url.to_string()));
        // Status and Retry-After combine, as on the POST side.
        let delete_signal = self
            .delete_error_retry_after_sequences
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front())
            .or_else(|| {
                self.delete_error_retry_afters
                    .lock()
                    .unwrap()
                    .get(url)
                    .copied()
            });
        let delete_status = self
            .delete_error_statuses
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front());
        if delete_status.is_some() || delete_signal.is_some() {
            let kind = delete_signal
                .map(|(kind, _)| kind)
                .or(delete_status.map(|(kind, _)| kind))
                .unwrap();
            let mut err = canned_error(kind, format!("canned DELETE error for {url}"));
            if let Some((_, status)) = delete_status {
                err = err.with_status(status);
            }
            if let Some((_, signal)) = delete_signal {
                err = err.with_retry_after_signal(signal);
            }
            if self
                .delete_error_may_have_applied
                .lock()
                .unwrap()
                .contains(url)
            {
                err = err.with_may_have_applied();
            }
            return Err(err);
        }
        if let Some(kind) = self
            .delete_error_sequences
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front())
        {
            return Err(canned_error(kind, format!("canned DELETE error for {url}")));
        }
        if let Some(kind) = self.delete_errors.lock().unwrap().get(url).cloned() {
            return Err(canned_error(kind, format!("canned DELETE error for {url}")));
        }
        self.deletes
            .lock()
            .unwrap()
            .get(url)
            .cloned()
            .ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::NetworkError,
                    format!("no canned DELETE response for {url}"),
                )
            })
    }

    fn delete_json_with(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // The JSON-body twin of delete: the recorded call carries
        // the body, so a test can assert the cancel DELETE carried
        // the reviewer list.
        let authed = !matches!(credentials, Credentials::None);
        self.delete_json_calls
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_string(), authed));
        self.deletes
            .lock()
            .unwrap()
            .get(url)
            .cloned()
            .ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::NetworkError,
                    format!("no canned DELETE response for {url}"),
                )
            })
    }

    fn delete_xml_with_body(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        let authed = !matches!(credentials, Credentials::None);
        self.delete_xml_calls
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_string(), authed));
        self.mutation_calls
            .lock()
            .unwrap()
            .push(("DELETE".to_string(), url.to_string()));
        if let Some(kind) = self.delete_errors.lock().unwrap().get(url).cloned() {
            return Err(canned_error(kind, format!("canned DELETE error for {url}")));
        }
        self.deletes
            .lock()
            .unwrap()
            .get(url)
            .cloned()
            .ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::NetworkError,
                    format!("no canned DELETE response for {url}"),
                )
            })
    }

    fn put(&self, url: &str, body: &str, credentials: &Credentials) -> Result<String, GeectlError> {
        // Fixtures do not distinguish content types: the transport
        // tests in `http.rs` assert the header PUT sends.
        let authed = !matches!(credentials, Credentials::None);
        self.put_calls
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_string(), authed));
        self.mutation_calls
            .lock()
            .unwrap()
            .push(("PUT".to_string(), url.to_string()));
        if let Some((kind, signal)) = self
            .put_error_retry_afters
            .lock()
            .unwrap()
            .get(url)
            .copied()
        {
            return Err(canned_error(kind, format!("canned PUT error for {url}"))
                .with_retry_after_signal(signal));
        }
        if let Some(kind) = self
            .put_errors
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front())
        {
            return Err(canned_error(kind, format!("canned PUT error for {url}")));
        }
        self.puts.lock().unwrap().get(url).cloned().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::NetworkError,
                format!("no canned PUT response for {url}"),
            )
        })
    }

    fn put_file(
        &self,
        url: &str,
        body: &str,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // Fixtures do not distinguish content types: the transport
        // tests in `http.rs` assert the header each method sends.
        self.put(url, body, credentials)
    }

    fn put_bytes(
        &self,
        url: &str,
        body: &[u8],
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // Fixtures do not distinguish content types: the transport
        // tests in `http.rs` assert the header each method sends.
        // The body IS recorded as bytes, so a test can assert the
        // exact bytes a binary upload carried.
        let authed = !matches!(credentials, Credentials::None);
        self.put_bytes_calls
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_vec(), authed));
        // A registered hook mutates the fixture mid-exchange; it
        // runs with no fake lock held (the Arc is cloned out
        // first), so it cannot deadlock on the fake's mutexes.
        let hook = self.put_hooks.lock().unwrap().get(url).cloned();
        if let Some(hook) = hook {
            hook();
        }
        // A byte PUT is a PUT: the same canned error sequence
        // applies as for a text PUT.
        if let Some((kind, signal)) = self
            .put_error_retry_afters
            .lock()
            .unwrap()
            .get(url)
            .copied()
        {
            return Err(canned_error(kind, format!("canned PUT error for {url}"))
                .with_retry_after_signal(signal));
        }
        if let Some(kind) = self
            .put_errors
            .lock()
            .unwrap()
            .get_mut(url)
            .and_then(|queue| queue.pop_front())
        {
            return Err(canned_error(kind, format!("canned PUT error for {url}")));
        }
        self.put_bytes
            .lock()
            .unwrap()
            .get(url)
            .cloned()
            .ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::NetworkError,
                    format!("no canned PUT bytes response for {url}"),
                )
            })
    }

    fn put_file_path(
        &self,
        url: &str,
        path: &std::path::Path,
        credentials: &Credentials,
    ) -> Result<String, GeectlError> {
        // The streamed file PUT records like the byte PUT —
        // the file's bytes verbatim — so a test asserts what
        // landed whichever shape uploaded it. A missing file
        // refuses like the real client.
        let body = std::fs::read(path).map_err(|e| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!("cannot read {}: {e}", path.display()),
            )
        })?;
        self.put_bytes(url, &body, credentials)
    }
}

pub(crate) fn basic_credentials() -> Credentials {
    Credentials::Basic {
        username: "scarabeus_iv".to_string(),
        password: "secret".into(),
    }
}

pub(crate) fn payload() -> SrPayload {
    SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            "Update foo to 2.0",
            "-------------------------------------------------------------------\nFri Nov 20 07:00:00 UTC 2026 - Tomáš Chvátal <tomas.chvatal@gmail.com>\n\n- Update to version 2.0.\n",
            &[],
        )
        .unwrap()
}

/// The open-submission warnings search URL for a package: the
/// same search the filing path runs — never hardcoded.
pub(crate) fn warnings_search_url(project: &str, package: &str) -> String {
    let search = crate::pull_request::open_submissions_search(project, package);
    build_url(
        "https://api.opensuse.org",
        &["search", "request"],
        &[(
            "match",
            &search
                .match_expr()
                .expect("the open-submissions search builds a match expression"),
        )],
    )
}

/// The recorded-hop history search URL for a devel pair: the
/// accepted/open submit search
/// `factory_candidates_from_request_history` runs — never
/// hardcoded.
pub(crate) fn history_search_url(project: &str, package: &str) -> String {
    let search = RequestSearch::new()
        .source_projects(vec![project.to_string()])
        .source_packages(vec![package.to_string()])
        .target_projects(vec!["openSUSE:Factory".to_string()])
        .states(vec![
            RequestState::Accepted,
            RequestState::New,
            RequestState::Review,
        ])
        .types(vec!["submit".to_string()]);
    build_url(
        "https://api.opensuse.org",
        &["search", "request"],
        &[(
            "match",
            &search
                .match_expr()
                .expect("the history search builds a match expression"),
        )],
    )
}

pub(crate) fn search_without_states() -> RequestSearch {
    RequestSearch::new().states(Vec::new())
}

/// Register the Factory package meta read the Factory-record
/// arm sends for a filing to `target_project`/`target_package`,
/// recording the target as the package's devel so the filing
/// proceeds.
pub(crate) fn with_factory_meta_recording_target(
    http: FakeHttp,
    target_project: &str,
    target_package: &str,
) -> FakeHttp {
    // The open-submission warnings search runs on every filing,
    // so the canned filing answers it with an empty collection
    // too — see `with_filing_spec_versions`.
    let warnings_url = warnings_search_url(target_project, target_package);
    // The live scmsync guard reads the target project meta on
    // every filing, so the canned filing answers it as an
    // ordinary project too. A test about a scmsync-fed or
    // missing target registers its own read instead.
    http.with_project_meta(target_project)
        .with_get(&warnings_url, "<collection matches=\"0\"></collection>")
        .with_get(
            &format!(
                "https://api.opensuse.org/source/openSUSE:Factory/{target_package}/_meta"
            ),
            &format!(
                "<package name=\"{target_package}\" project=\"openSUSE:Factory\"><devel project=\"{target_project}\" package=\"{target_package}\"/></package>"
            ),
        )
}

/// Register the spec reads a live filing's version guard sends:
/// the authenticated `<package>.spec` cats for the source at
/// `source_version` and the target at `target_version`. The guard
/// reads the source first, then the target, and files when the
/// filed version is not older than the target's. The Factory
/// package meta is registered too, recording the target as the
/// package's devel: every filing to a plausible devel target
/// verifies the Factory record first, and a record naming the
/// target lets the filing proceed. Tests that need another
/// Factory record register their own read instead. Both packages'
/// directory listings are registered too, each naming only its
/// own spec: the new-dependency check unions the listed specs,
/// and a listing failure other than a 404 fails the filing, so
/// a filing that reaches the check needs both listings to answer.
/// The `.changes` text the filing fixtures share: one new entry
/// on top of the target's entries, in the shape the changelog
/// validator accepts — a blank line before each separator, the
/// detail as `* ` sub-bullets under the top bullet, and no
/// version claim in the new entry, so equal-version filings
/// pass. The tail (the target's entries) is byte-identical to
/// [`FILING_CHANGES_BASE`], which is how the validator tells
/// the new entries from the base. Mirrors the B-round
/// `CHANGES_NEW` in `payload.rs` tests.
pub(crate) const FILING_CHANGES_NEW: &str = "-------------------------------------------------------------------\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";

/// The target side of [`FILING_CHANGES_NEW`]: the two older
/// entries, byte-identical to the new file's tail. Mirrors the
/// B-round `CHANGES_BASE` in `payload.rs` tests.
pub(crate) const FILING_CHANGES_BASE: &str = "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";

/// [`FILING_CHANGES_NEW`] with the new entry covering a
/// dependency change: for a filing whose spec adds a
/// `Requires:` at an unchanged version, the coverage rule
/// needs the new entry to name the change, so the detail line
/// says so.
pub(crate) const FILING_CHANGES_NEW_DEP: &str = "-------------------------------------------------------------------\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a crash (boo#123456)\n  * Add a dependency.\n\n-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";

/// Answer `project`'s `OSRT:Config` read with an allowing
/// config, so a filing fixture exercises the SLE/SLFO guard's
/// allow path explicitly instead of its transport fail-open.
/// A fixture that needs another config registers it after this
/// one: a later body overwrites, a later error takes precedence.
pub(crate) fn with_allowing_osrt_config(http: FakeHttp, project: &str) -> FakeHttp {
    http.with_get(
        &format!("https://api.opensuse.org/source/{project}/_attribute/OSRT:Config"),
        "<attributes><attribute namespace=\"OSRT\" name=\"Config\"><value>check-source-allow-source-in-sle = True\n</value></attribute></attributes>",
    )
}

pub(crate) fn with_filing_spec_versions(
    http: FakeHttp,
    source_project: &str,
    source_package: &str,
    source_version: &str,
    target_project: &str,
    target_package: &str,
    target_version: &str,
) -> FakeHttp {
    // The post-create sweep re-reads the hop after the create, so
    // the canned filing answers that search with an empty
    // collection too: a test that files and asserts on the sweep
    // overrides this URL with its own canned response.
    let sweep_match = format!(
        "(state/@name='new' or state/@name='review') and action/@type='submit' and action[source/@project='{source_project}' and source/@package='{source_package}' and target/@project='{target_project}' and target/@package='{target_package}']"
    );
    let sweep_url = build_url(
        "https://api.opensuse.org",
        &["search", "request"],
        &[("match", &sweep_match)],
    );
    // The open-submission warnings search runs on every filing,
    // so the canned filing answers it with an empty collection
    // too: a test that files with open submissions on the target
    // overrides this URL with its own canned response.
    let warnings_url = warnings_search_url(target_project, target_package);
    // The filing check runs the changelog validator over the
    // source-vs-base file sets, and a submission carries a
    // `.changes` entry: the source carries one new entry on top of
    // the target's entry, so the check sees the submission instead
    // of refusing it as entry-less. The shared texts are
    // [`FILING_CHANGES_NEW`] / [`FILING_CHANGES_BASE`]: the new
    // entry claims no version, so equal-version filings pass,
    // and the old entries are byte-identical on both sides.
    // A Factory filing checks the source project carries the
    // required maintainer group explicitly, so the canned filing
    // answers the source project meta read with it present. A
    // test that needs it absent registers its own read instead.
    let http = if target_project == "openSUSE:Factory" {
        http.with_project_meta(source_project)
    } else {
        http
    };
    with_factory_meta_recording_target(http, target_project, target_package)
        .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
        .with_get(&warnings_url, "<collection matches=\"0\"></collection>")
        .with_get(
        &format!(
            "https://api.opensuse.org/source/{source_project}/{source_package}/{source_package}.spec"
        ),
        &format!("Name: {source_package}\nVersion: {source_version}\nRelease: 1\n%changelog\n"),
    )
    .with_get(
        &format!(
            "https://api.opensuse.org/source/{source_project}/{source_package}/{source_package}.changes"
        ),
        FILING_CHANGES_NEW,
    )
    .with_get(
        &format!("https://api.opensuse.org/source/{source_project}/{source_package}"),
        &format!(
            "<directory name=\"{source_project}/{source_package}\"><entry name=\"{source_package}.spec\"/><entry name=\"{source_package}.changes\"/></directory>"
        ),
    )
    .with_get(
        &format!(
            "https://api.opensuse.org/source/{target_project}/{target_package}/{target_package}.spec"
        ),
        &format!("Name: {target_package}\nVersion: {target_version}\nRelease: 1\n%changelog\n"),
    )
    .with_get(
        &format!(
            "https://api.opensuse.org/source/{target_project}/{target_package}/{target_package}.changes"
        ),
        FILING_CHANGES_BASE,
    )
    .with_get(
        &format!("https://api.opensuse.org/source/{target_project}/{target_package}"),
        &format!(
            "<directory name=\"{target_project}/{target_package}\"><entry name=\"{target_package}.spec\"/><entry name=\"{target_package}.changes\"/></directory>"
        ),
    )
}

/// A controllable retry clock for deadline-bounded retry tests:
/// `sleep` advances virtual time by the requested delay plus a
/// fixed overshoot, so a delay admitted strictly inside the
/// budget wakes at or past the deadline — the shape the real
/// clock reaches only via OS sleep overshoot. An overshoot of
/// zero wakes strictly inside the budget instead, so the same
/// clock pins both wake outcomes deterministically. `slept`
/// records the total delay slept, which is what distinguishes
/// a wake past the deadline from a pre-sleep refusal: both
/// return the original error with the same calls and lines,
/// and only the wake path slept.
pub(crate) struct ControllableRetryClock {
    now: std::sync::Mutex<std::time::Instant>,
    slept: std::sync::Mutex<std::time::Duration>,
    overshoot: std::time::Duration,
}

impl ControllableRetryClock {
    /// A clock starting at the current time whose sleeps overshoot
    /// by `overshoot`.
    pub(crate) fn new(overshoot: std::time::Duration) -> Self {
        Self {
            now: std::sync::Mutex::new(std::time::Instant::now()),
            slept: std::sync::Mutex::new(std::time::Duration::ZERO),
            overshoot,
        }
    }

    /// The total delay this clock has slept.
    pub(crate) fn slept(&self) -> std::time::Duration {
        *self.slept.lock().unwrap()
    }
}

impl super::client::RetryClock for ControllableRetryClock {
    fn now(&self) -> std::time::Instant {
        *self.now.lock().unwrap()
    }

    fn sleep(&self, duration: std::time::Duration) {
        *self.slept.lock().unwrap() += duration;
        let mut now = self.now.lock().unwrap();
        *now += duration + self.overshoot;
    }
}

/// A `git http-backend` server rooted at `root`, serving smart
/// HTTP on 127.0.0.1. The git-backed tests clone, fetch,
/// and push through it: the production git paths only accept
/// http(s) URLs, so the test origins must be served over
/// HTTP — a local path would be refused, and a dumb static
/// server cannot serve pushes. Each request spawns
/// `git http-backend` with the CGI environment (all request
/// headers as `HTTP_*`, so `Git-Protocol: version=2` reaches
/// it), and the response is written back with
/// `Connection: close`.
pub(crate) struct HttpBackendServer {
    pub(crate) port: u16,
    shutdown: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl HttpBackendServer {
    pub(crate) fn new(root: PathBuf) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = shutdown.clone();
        // `git --exec-path` locates `git-http-backend` for
        // this git installation.
        let exec_path = crate::env::command("git")
            .arg("--exec-path")
            .output()
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .unwrap_or_default();
        let backend = PathBuf::from(exec_path).join("git-http-backend");
        crate::env::spawn_thread(move || {
            // A blocking accept: the wake-up connect in
            // `Drop` unblocks it for shutdown. An accept
            // error is never fatal — under a full test load
            // the process can briefly hit its file-descriptor
            // limit (`EMFILE`), and dropping the listener
            // over it would reset every later git connection;
            // the error is retried until fds free up or the
            // server is shut down.
            while !flag.load(std::sync::atomic::Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let root = root.clone();
                        let backend = backend.clone();
                        crate::env::spawn_thread(move || {
                            serve_http_backend(stream, &root, &backend);
                        });
                    }
                    Err(_) => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                }
            }
        });
        HttpBackendServer { port, shutdown }
    }
}

impl Drop for HttpBackendServer {
    fn drop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // Wake the accept loop so the thread exits.
        let _ = std::net::TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn serve_http_backend(stream: std::net::TcpStream, root: &Path, backend: &Path) {
    use std::io::{Read, Write};
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(60)));
    // One handle for the whole connection: the reader is
    // turned back into the stream for the response, so no
    // second file descriptor (and no failing clone) per
    // request.
    let mut reader = std::io::BufReader::new(stream);
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while head.len() < 65536 {
        match reader.read(&mut byte) {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
        }
    }
    let head_text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = head_text.lines();
    let Some(request_line) = lines.next() else {
        return;
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_string(), query.to_string()),
        None => (target.clone(), String::new()),
    };
    let mut content_length = 0usize;
    let mut content_type = String::new();
    let mut header_env: Vec<(String, String)> = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim().to_string();
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.parse().unwrap_or(0);
        } else if name.eq_ignore_ascii_case("content-type") {
            content_type = value.clone();
        }
        let env_name = format!("HTTP_{}", name.to_ascii_uppercase().replace('-', "_"));
        header_env.push((env_name, value));
    }
    let mut body = vec![0u8; content_length];
    // Reading zero bytes is a no-op, so no length guard is
    // needed here.
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    // The request is fully read: the reader turns back
    // into the stream for the response.
    let mut stream = reader.into_inner();
    let mut cmd = crate::env::command(backend);
    cmd.env("GIT_PROJECT_ROOT", root);
    cmd.env("GIT_HTTP_EXPORT_ALL", "1");
    cmd.env("PATH_INFO", &path);
    cmd.env("QUERY_STRING", &query);
    cmd.env("REQUEST_METHOD", &method);
    cmd.env("REMOTE_ADDR", "127.0.0.1");
    if !content_type.is_empty() {
        cmd.env("CONTENT_TYPE", &content_type);
    }
    cmd.env("CONTENT_LENGTH", content_length.to_string());
    for (name, value) in header_env {
        cmd.env(name, value);
    }
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::null());
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(_) => {
            let _ = stream.write_all(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            return;
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&body);
    }
    let output = child.wait_with_output();
    let Ok(output) = output else {
        let _ = stream.write_all(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return;
    };
    let stdout = output.stdout;
    let (headers, body) = match find_subsequence(&stdout, b"\r\n\r\n") {
        Some(pos) => (&stdout[..pos], &stdout[pos + 4..]),
        None => match find_subsequence(&stdout, b"\n\n") {
            Some(pos) => (&stdout[..pos], &stdout[pos + 2..]),
            None => (&stdout[..], &stdout[stdout.len()..]),
        },
    };
    let headers_text = String::from_utf8_lossy(headers).into_owned();
    let mut status = "200 OK".to_string();
    let mut header_lines = Vec::new();
    for line in headers_text.lines() {
        if let Some(value) = line.strip_prefix("Status:") {
            status = value.trim().to_string();
        } else if !line.trim().is_empty() {
            header_lines.push(line.to_string());
        }
    }
    let mut response = format!("HTTP/1.1 {status}\r\n");
    for line in header_lines {
        response.push_str(&line);
        response.push_str("\r\n");
    }
    response.push_str(&format!("Content-Length: {}\r\n", body.len()));
    response.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.write_all(body);
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_bearing_get_error_follows_the_canned_status_contract() {
        // Adding a message to a simulated NotFound must not drop
        // the 404 the kind-only fixture carries: absence guards
        // match the typed status, so the message-bearing shape
        // would otherwise read as "not absent".
        let http = FakeHttp::new().with_get_error_text(
            "https://api.opensuse.org/source/devel:tools/foo/_meta",
            ErrorKind::NotFound,
            "package not found: foo",
        );
        let err = http
            .get("https://api.opensuse.org/source/devel:tools/foo/_meta")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.status(), Some(404));
        assert!(err.context.contains("package not found: foo"), "{err:?}");

        // An explicit status overrides the canned default.
        let http = FakeHttp::new().with_get_error_text_status(
            "https://api.opensuse.org/source/devel:tools/foo/_meta",
            ErrorKind::NotFound,
            "gone",
            410,
        );
        let err = http
            .get("https://api.opensuse.org/source/devel:tools/foo/_meta")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.status(), Some(410));

        // A non-NotFound message error gains no invented status.
        let http = FakeHttp::new().with_get_error_text(
            "https://api.opensuse.org/source/devel:tools/foo/_meta",
            ErrorKind::ServerError,
            "service in progress",
        );
        let err = http
            .get("https://api.opensuse.org/source/devel:tools/foo/_meta")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(err.status(), None);
    }

    #[test]
    fn message_bearing_post_error_follows_the_canned_status_contract() {
        // The POST twin: no explicit status means the canned
        // default applies (404 for NotFound), and an explicit
        // override such as 410 is preserved, never rewritten to
        // the default.
        let url = "https://api.opensuse.org/request?cmd=create";
        let http = FakeHttp::new().with_post_error_text(
            url,
            ErrorKind::NotFound,
            "no maintained instances found",
        );
        let err = http.post(url, "", &Credentials::None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.status(), Some(404));
        assert!(
            err.context.contains("no maintained instances found"),
            "{err:?}"
        );

        let http =
            FakeHttp::new().with_post_error_text_status(url, ErrorKind::NotFound, "gone", 410);
        let err = http.post(url, "", &Credentials::None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert_eq!(err.status(), Some(410));

        let http = FakeHttp::new().with_post_error_text(
            url,
            ErrorKind::InvalidInput,
            "The request contains no actions.",
        );
        let err = http.post(url, "", &Credentials::None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(err.status(), None);
    }

    #[test]
    fn mirror_file_over_the_cap_is_refused() {
        // A canned mirror body over the caller's cap fails instead
        // of landing in the file: the cap is enforced in the fake
        // the same way as in the real client.
        let http =
            FakeHttp::new().with_mirror_file("https://mirror.example.com/pkg.rpm", &[b'a'; 100]);
        let path = crate::env::temp_dir().join(format!(
            "geectl-fake-mirror-over-cap-{}.rpm",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let err = http
            .get_to_file_mirror(
                "https://mirror.example.com/pkg.rpm",
                &Credentials::None,
                &path,
                10,
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
        assert!(err.context.contains("cap"), "{err:?}");
        assert!(!path.exists());
    }
}
