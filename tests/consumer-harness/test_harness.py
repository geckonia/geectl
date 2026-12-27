#!/usr/bin/env python3
"""Unit tests for the consumer harness seed (no containers, no network).

Run: python3 -m unittest discover -s tests/consumer-harness -p "test_*.py" -v
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import seed


class LoopbackValidationTest(unittest.TestCase):
    def test_accepts_loopback_bases(self):
        for url in (
            "http://127.0.0.1:3120",
            "http://localhost:3120/",
            "http://[::1]:3120",
        ):
            self.assertTrue(seed.validate_loopback_base(url).startswith("http://"))

    def test_refuses_live_and_foreign_bases(self):
        for url in (
            "https://api.opensuse.org",
            "http://api.opensuse.org:80",
            "https://127.0.0.1:3120",
            "http://127.0.0.1",
            "http://user:pass@127.0.0.1:3120",
            "http://127.0.0.1:3120/source",
            "http://127.0.0.1:3120?x=1",
            "http://127.0.0.1.evil.example:3120",
            "http://127.0.0.1:0",
            "http://127.0.0.1:99999",
            "http://127.0.0.1:abc",
            "",
        ):
            with self.assertRaises(seed.SeedError, msg=url):
                seed.validate_loopback_base(url)


class FakeInstance:
    """In-memory OBS state: path -> (status, body), plus a call log."""

    def __init__(self):
        self.state = {}
        self.calls = []

    def fetch(self, path):
        return self.state.get(path, (404, "not found"))

    def run(self, args):
        self.calls.append(args)
        if args[:2] == ["remote", "create-project"]:
            self.state[f"/source/{args[-1]}/_meta"] = (200, f"<title>{seed.MARKER}</title>")
            return {}
        if args[:2] == ["remote", "create-package"]:
            project, package = args[-2], args[-1]
            self.state[f"/source/{project}/{package}/_meta"] = (
                200, f"<title>{seed.MARKER}</title>")
            return {}
        if args[:2] == ["remote", "upload-file"]:
            project, package, filename = args[-3], args[-2], args[-1]
            with open(args[args.index("--from") + 1], encoding="utf-8") as handle:
                self.state[f"/source/{project}/{package}/{filename}"] = (200, handle.read())
            return {}
        if args[:2] == ["remote", "set-package-meta"]:
            return {}
        if args[:2] == ["request", "file"]:
            return {"id": 42}
        raise AssertionError(f"unexpected geectl call: {args}")


class SeedTest(unittest.TestCase):
    def test_seed_creates_fixture_and_files_request(self):
        fake = FakeInstance()
        with tempfile.TemporaryDirectory() as workdir:
            result = seed.Seeder(fake.fetch, fake.run).seed(workdir)
        self.assertEqual(result["request_id"], "42")
        self.assertEqual(set(result["projects"].values()), {"created"})
        self.assertEqual(len(result["packages"]), 9)
        filed = [c for c in fake.calls if c[:2] == ["request", "file"]]
        self.assertEqual(len(filed), 1)
        self.assertIn("--without-cleanup", filed[0])

    def test_reseed_reuses_marker_state_without_recreating(self):
        fake = FakeInstance()
        with tempfile.TemporaryDirectory() as workdir:
            seed.Seeder(fake.fetch, fake.run).seed(workdir)
            fake.calls.clear()
            result = seed.Seeder(fake.fetch, fake.run).seed(workdir)
        self.assertEqual(set(result["projects"].values()), {"reused"})
        creates = [c for c in fake.calls if "create-project" in c or "create-package" in c]
        uploads = [c for c in fake.calls if "upload-file" in c]
        self.assertEqual(creates, [])
        self.assertEqual(uploads, [])

    def test_foreign_project_refuses(self):
        fake = FakeInstance()
        fake.state["/source/consumer-devel/_meta"] = (200, "<title>someone else</title>")
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                seed.Seeder(fake.fetch, fake.run).seed(workdir)

    def test_marker_in_description_is_foreign_and_preflight_blocks_all_writes(self):
        # Marker substring outside <title> must not count, and the
        # refusal must precede every mutation (consumer-home missing
        # would otherwise be created before devel is checked).
        fake = FakeInstance()
        fake.state["/source/consumer-devel/_meta"] = (
            200,
            f"<project><title>someone else</title>"
            f"<description>{seed.MARKER}</description></project>",
        )
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                seed.Seeder(fake.fetch, fake.run).seed(workdir)
        self.assertEqual(fake.calls, [])

    def test_foreign_package_preflight_blocks_project_creation(self):
        fake = FakeInstance()
        fake.state["/source/consumer-target/consumer-pkg-c/_meta"] = (
            200, "<package><title>foreign</title></package>")
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                seed.Seeder(fake.fetch, fake.run).seed(workdir)
        self.assertEqual(fake.calls, [])

    def test_unparsable_meta_refuses_before_writes(self):
        fake = FakeInstance()
        fake.state["/source/consumer-home/_meta"] = (200, "not xml at all")
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                seed.Seeder(fake.fetch, fake.run).seed(workdir)
        self.assertEqual(fake.calls, [])

    def test_unread_state_refuses(self):
        fake = FakeInstance()
        fake.state["/source/consumer-home/_meta"] = (500, "boom")
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                seed.Seeder(fake.fetch, fake.run).seed(workdir)


class FetchProxyTest(unittest.TestCase):
    def test_loopback_fetch_ignores_proxy_env(self):
        import http.server
        import threading
        from unittest import mock

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"<project><title>ok</title></project>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            # A dead proxy: if the fetch honoured it, this would fail
            # (and with a live one the Basic auth would leak to it).
            env = {"http_proxy": "http://127.0.0.1:1", "https_proxy": "http://127.0.0.1:1"}
            with mock.patch.dict(os.environ, env):
                # no_proxy must not be what saves us.
                os.environ.pop("no_proxy", None)
                os.environ.pop("NO_PROXY", None)
                fetch = seed.make_fetch(base, "Admin", "opensuse")
                status, body = fetch("/source/consumer-home/_meta")
            self.assertEqual(status, 200)
            self.assertIn("<title>ok</title>", body)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
