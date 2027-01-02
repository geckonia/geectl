//! Exact-delta metrics probes for pre-send HTTP failures.
//!
//! One test function in its own integration binary: the counters
//! are process-global, so exact deltas need a process where no
//! other test records into them in parallel. Scenarios run
//! sequentially against loopback servers.

// Integration tests drive the binary and the process environment directly,
// outside the library env seam.
#![allow(clippy::disallowed_methods)]
use geectl::auth::Credentials;
use geectl::error::ErrorKind;
use geectl::http::{HttpClient, Timeout, UreqClient};
use geectl::metrics::{self, CountersSnapshot};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

#[derive(Clone, Copy)]
enum Mode {
    /// Answer every connection with a plain HTTP response: an
    /// `https://` request to it fails the TLS handshake on
    /// non-TLS bytes.
    PlainHttp,
    /// Accept and close at once: the handshake sees EOF.
    Close,
    /// Accept and hold without sending: the handshake stalls.
    Stall,
    /// Read the request, then close without answering: the
    /// attempt was sent and the response was lost.
    ReadThenClose,
}

struct Server {
    port: u16,
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    fn start(mode: Mode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
        let port = listener.local_addr().expect("local addr").port();
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let connections = Arc::clone(&connections);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut held: Vec<TcpStream> = Vec::new();
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            connections.fetch_add(1, Ordering::SeqCst);
                            match mode {
                                Mode::PlainHttp => {
                                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                                    let mut buf = [0u8; 4096];
                                    let _ = stream.read(&mut buf);
                                    let _ = stream.write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                                    );
                                }
                                Mode::Close => {}
                                Mode::Stall => held.push(stream),
                                Mode::ReadThenClose => {
                                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                                    let mut buf = [0u8; 4096];
                                    let _ = stream.read(&mut buf);
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })
        };
        Server {
            port,
            connections,
            stop,
            thread: Some(thread),
        }
    }

    fn url(&self, scheme: &str) -> String {
        format!("{scheme}://127.0.0.1:{}/x", self.port)
    }

    fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn delta(before: CountersSnapshot, after: CountersSnapshot) -> (u64, u64, u64) {
    (
        after.http_requests - before.http_requests,
        after.http_retries - before.http_retries,
        after.http_errors - before.http_errors,
    )
}

fn make_client(timeout: Timeout) -> UreqClient {
    UreqClient::with_auth_and_proxy(timeout, None, None).expect("client builds")
}

#[test]
fn pre_send_failures_record_no_request_on_any_executor() {
    let client = make_client(Timeout::default());

    // A TLS handshake failure is pre-send on every executor: no
    // request recorded, no retry, one error per call, and the
    // failure maps to TlsError. The server counts connections,
    // so a retry would show there as well as in the counters.
    let plain = Server::start(Mode::PlainHttp);
    let https = plain.url("https");

    let before = metrics::snapshot();
    let err = client.get_with(&https, &Credentials::None).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TlsError, "GET handshake: {err}");
    assert_eq!(delta(before, metrics::snapshot()), (0, 0, 1), "GET delta");
    assert_eq!(plain.connection_count(), 1, "GET must not retry TLS");

    let before = metrics::snapshot();
    let err = client
        .get_bytes_with_headers(&https, &Credentials::None, &[], 1024)
        .unwrap_err();
    assert_eq!(
        err.kind(),
        ErrorKind::TlsError,
        "capped GET handshake: {err}"
    );
    assert_eq!(
        delta(before, metrics::snapshot()),
        (0, 0, 1),
        "capped delta"
    );
    assert_eq!(plain.connection_count(), 2, "capped GET must not retry TLS");

    let before = metrics::snapshot();
    let err = client.put(&https, "<x/>", &Credentials::None).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TlsError, "PUT handshake: {err}");
    assert!(
        !err.may_have_applied(),
        "PUT never sent cannot have applied"
    );
    assert_eq!(delta(before, metrics::snapshot()), (0, 0, 1), "PUT delta");
    assert_eq!(plain.connection_count(), 3, "PUT must not retry TLS");

    let before = metrics::snapshot();
    let err = client.post(&https, "<x/>", &Credentials::None).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TlsError, "POST handshake: {err}");
    assert_eq!(delta(before, metrics::snapshot()), (0, 0, 1), "POST delta");

    let before = metrics::snapshot();
    let err = client
        .patch_json_with(&https, "{}", &Credentials::None)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TlsError, "PATCH handshake: {err}");
    assert_eq!(delta(before, metrics::snapshot()), (0, 0, 1), "PATCH delta");

    let before = metrics::snapshot();
    let err = client.delete(&https, &Credentials::None).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TlsError, "DELETE handshake: {err}");
    assert_eq!(
        delta(before, metrics::snapshot()),
        (0, 0, 1),
        "DELETE delta"
    );

    let mirror_path = std::env::temp_dir().join(format!(
        "geectl-http-metrics-mirror-{}.rpm",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&mirror_path);
    let before = metrics::snapshot();
    let err = client
        .get_to_file_mirror(&https, &Credentials::None, &mirror_path, 1024)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TlsError, "mirror handshake: {err}");
    assert_eq!(
        delta(before, metrics::snapshot()),
        (0, 0, 1),
        "mirror delta"
    );

    let before = metrics::snapshot();
    let err = match client.get_event_stream(&https, Duration::from_secs(5)) {
        Ok(_) => panic!("event stream handshake must fail"),
        Err(err) => err,
    };
    assert_eq!(err.kind(), ErrorKind::TlsError, "event handshake: {err}");
    assert_eq!(delta(before, metrics::snapshot()), (0, 0, 1), "event delta");
    drop(plain);

    // The closing-server handshake shape (EOF, not corrupt
    // bytes) is the same pre-send TLS failure.
    let closing = Server::start(Mode::Close);
    let before = metrics::snapshot();
    let err = client
        .get_with(&closing.url("https"), &Credentials::None)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TlsError, "closing GET: {err}");
    assert_eq!(
        delta(before, metrics::snapshot()),
        (0, 0, 1),
        "closing delta"
    );
    assert_eq!(closing.connection_count(), 1, "closing GET must not retry");
    drop(closing);

    // A sent attempt whose response is lost still counts: the
    // pre-send classification must not swallow post-send io.
    let severing = Server::start(Mode::ReadThenClose);
    let before = metrics::snapshot();
    let err = client
        .post(&severing.url("http"), "<x/>", &Credentials::None)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NetworkError, "sent POST: {err}");
    assert_eq!(delta(before, metrics::snapshot()), (1, 0, 1), "sent delta");
    drop(severing);

    // A connect-phase timeout records no request and does not
    // flag a PUT as possibly applied: the handshake stalled, so
    // nothing reached the wire. PUT retries the timeout within
    // its budget; every attempt is pre-send.
    let stall = Server::start(Mode::Stall);
    let put_client = make_client(
        Timeout::new(
            Duration::from_millis(100),
            Duration::from_millis(300),
            Duration::from_secs(1),
        )
        .expect("timeout valid"),
    );
    let before = metrics::snapshot();
    let err = put_client
        .put(&stall.url("https"), "<x/>", &Credentials::None)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Timeout, "PUT connect timeout: {err}");
    assert!(
        !err.may_have_applied(),
        "connect-timeout PUT cannot have applied"
    );
    assert_eq!(
        delta(before, metrics::snapshot()),
        (0, 0, 1),
        "PUT connect-timeout delta"
    );

    // The global deadline firing during connect is still a
    // pre-send timeout: the phase, not the budget that fired,
    // decides whether the attempt was sent.
    let global_client = make_client(
        Timeout::new(
            Duration::from_secs(5),
            Duration::from_millis(300),
            Duration::from_millis(600),
        )
        .expect("timeout valid"),
    );
    let before = metrics::snapshot();
    let err = global_client
        .get_with(&stall.url("https"), &Credentials::None)
        .unwrap_err();
    assert_eq!(
        err.kind(),
        ErrorKind::Timeout,
        "GET global-in-connect: {err}"
    );
    assert_eq!(
        delta(before, metrics::snapshot()),
        (0, 0, 1),
        "GET global-in-connect delta"
    );
    drop(stall);
}
