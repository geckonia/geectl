#!/usr/bin/env python3
"""Unit tests for the consumer harness seed (no containers, no network).

Run: python3 -m unittest discover -s tests/consumer-harness -p "test_*.py" -v
"""

import json
import os
import subprocess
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
        if args[:2] == ["gitea", "repo-create"]:
            self.state["gitea-repo"] = (200, json.dumps(
                {"description": f"{seed.MARKER}: {seed.GIT_PACKAGE}"}))
            return {}
        if args[:2] == ["remote", "create-package"]:
            project, package = args[-2], args[-1]
            if package == seed.GIT_PACKAGE:
                self.state[f"/source/{project}/{package}/_scmsync.obsinfo"] = (
                    200, "commit: abc123\n")
            self.state[f"/source/{project}/{package}/_meta"] = (
                200, f"<title>{seed.MARKER}</title>")
            return {}
        if args[:2] == ["remote", "upload-file"]:
            project, package, filename = args[-3], args[-2], args[-1]
            with open(args[args.index("--from") + 1], encoding="utf-8") as handle:
                self.state[f"/source/{project}/{package}/{filename}"] = (200, handle.read())
            return {}
        if args[:2] == ["remote", "set-package-meta"]:
            if args[-1] == seed.GIT_PACKAGE:
                project = args[-2]
                self.state[f"/source/{project}/{seed.GIT_PACKAGE}/_scmsync.obsinfo"] = (
                    200, "commit: abc123\n")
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


    def test_unread_state_refuses(self):
        fake = FakeInstance()
        fake.state["/source/consumer-home/_meta"] = (500, "boom")
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                seed.Seeder(fake.fetch, fake.run).seed(workdir)


def scmsync_cfg(fake, git_status="pushed"):
    return {
        "clone_url": "http://geectl-gitea-live:3000/geectl/consumer-pkg-git.git",
        "gitea_user": "geectl",
        "gitea_fetch": lambda path: (
            (200, json.dumps({"login": "geectl"}))
            if path == "/api/v1/user"
            else fake.state.get("gitea-repo", (404, "no"))),
        "git_seed": lambda workdir: (git_status, "abc123"),
        "sync_timeout": 5,
        "sync_interval": 0,
    }


class ScmsyncSeedTest(unittest.TestCase):
    def test_scmsync_base_validation(self):
        for url in ("http://geectl-gitea-live:3000", "http://127.0.0.1:3121"):
            self.assertTrue(seed.validate_scmsync_base(url).startswith("http://"))
        for url in ("https://geectl-gitea-live:3000",
                    "http://src.opensuse.org:3000",
                    "http://user@geectl-gitea-live:3000",
                    "http://geectl-gitea-live:3000/path",
                    "http://134744072:3000",
                    "http://0x08080808:3000",
                    "http://münchen:3000",
                    "http://geectl-gitea-live:99999",
                    "http://geectl-gitea-live:abc",
                    "http://geectl-gitea-live",
                    "http://geectl-\tgitea-live:3000",
                    "http://127.0.0.1"):
            with self.assertRaises(seed.SeedError, msg=url):
                seed.validate_scmsync_base(url)

    def test_seed_creates_git_backed_package_and_waits_for_sync(self):
        fake = FakeInstance()
        with tempfile.TemporaryDirectory() as workdir:
            result = seed.Seeder(fake.fetch, fake.run,
                                 scmsync=scmsync_cfg(fake)).seed(workdir)
        self.assertEqual(result["git"]["repo_status"], "created")
        self.assertEqual(result["git"]["package_status"], "created")
        self.assertEqual(result["git"]["head"], "abc123")
        creates = [c for c in fake.calls
                   if c[:2] == ["remote", "create-package"]
                   and c[-1] == seed.GIT_PACKAGE]
        self.assertEqual(len(creates), 1)
        self.assertIn("--scmsync", creates[0])
        self.assertIn(
            "http://geectl-gitea-live:3000/geectl/consumer-pkg-git.git#main",
            creates[0])

    def test_reseed_reuses_repo_and_package_reasserting_wiring(self):
        fake = FakeInstance()
        with tempfile.TemporaryDirectory() as workdir:
            seed.Seeder(fake.fetch, fake.run,
                        scmsync=scmsync_cfg(fake)).seed(workdir)
            fake.calls.clear()
            result = seed.Seeder(
                fake.fetch, fake.run,
                scmsync=scmsync_cfg(fake, git_status="reused")).seed(workdir)
        self.assertEqual(result["git"]["repo_status"], "reused")
        self.assertEqual(result["git"]["package_status"], "reused")
        self.assertEqual([c for c in fake.calls if "repo-create" in c], [])
        wiring = [c for c in fake.calls
                  if c[:2] == ["remote", "set-package-meta"]
                  and "--scmsync" in c]
        self.assertEqual(len(wiring), 1)

    def test_foreign_gitea_repo_refuses(self):
        fake = FakeInstance()
        fake.state["gitea-repo"] = (200, json.dumps({"description": "mine"}))
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                seed.Seeder(fake.fetch, fake.run,
                            scmsync=scmsync_cfg(fake)).seed(workdir)

    def test_sync_timeout_refuses(self):
        fake = FakeInstance()
        cfg = scmsync_cfg(fake)
        cfg["sync_timeout"] = 0
        orig_run = fake.run
        def run(args):
            result = orig_run(args)
            if args[-1] == seed.GIT_PACKAGE:
                fake.state.pop(
                    f"/source/{seed.GIT_PROJECT}/{seed.GIT_PACKAGE}"
                    "/_scmsync.obsinfo", None)
            return result
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                seed.Seeder(fake.fetch, run, scmsync=cfg).seed(workdir)


class GitSeedTest(unittest.TestCase):
    def test_push_then_reuse_against_local_bare_repo(self):
        with tempfile.TemporaryDirectory() as tmp:
            bare = os.path.join(tmp, "repo.git")
            subprocess.run(["git", "init", "--bare", "-b", "main", bare],
                           check=True, capture_output=True)
            token = os.path.join(tmp, "token")
            with open(token, "w", encoding="utf-8") as handle:
                handle.write("unused-locally\n")
            git_seed = seed.make_git_seed(bare, token)
            status, head = git_seed(tmp)
            self.assertEqual(status, "pushed")
            self.assertEqual(len(head), 40)
            status2, head2 = git_seed(tmp)
            self.assertEqual((status2, head2), ("reused", head))

    def test_foreign_branch_and_extra_file_refuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            bare = os.path.join(tmp, "repo.git")
            subprocess.run(["git", "init", "--bare", "-b", "master", bare],
                           check=True, capture_output=True)
            work = os.path.join(tmp, "work")
            subprocess.run(["git", "clone", bare, work],
                           check=True, capture_output=True)
            env = dict(os.environ, GIT_AUTHOR_NAME="x",
                       GIT_AUTHOR_EMAIL="x@example.invalid",
                       GIT_COMMITTER_NAME="x",
                       GIT_COMMITTER_EMAIL="x@example.invalid")
            for name, content in seed.git_seed_files().items():
                with open(os.path.join(work, name), "w") as handle:
                    handle.write(content)
            with open(os.path.join(work, "foreign.spec"), "w") as handle:
                handle.write("Name: foreign\n")
            subprocess.run(["git", "add", "-A"], cwd=work, env=env,
                           check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "foreign"], cwd=work,
                           env=env, check=True, capture_output=True)
            subprocess.run(["git", "push", "origin", "master"], cwd=work,
                           env=env, check=True, capture_output=True)
            token = os.path.join(tmp, "token")
            with open(token, "w") as handle:
                handle.write("unused\n")
            with self.assertRaises(seed.SeedError):
                seed.make_git_seed(bare, token)(tmp)


    def test_symlink_entry_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            bare = os.path.join(tmp, "repo.git")
            subprocess.run(["git", "init", "--bare", "-b", "main", bare],
                           check=True, capture_output=True)
            token = os.path.join(tmp, "token")
            with open(token, "w") as handle:
                handle.write("unused\n")
            seed.make_git_seed(bare, token)(tmp)
            work = os.path.join(tmp, "work")
            subprocess.run(["git", "clone", bare, work],
                           check=True, capture_output=True)
            env = dict(os.environ, GIT_AUTHOR_NAME="x",
                       GIT_AUTHOR_EMAIL="x@example.invalid",
                       GIT_COMMITTER_NAME="x",
                       GIT_COMMITTER_EMAIL="x@example.invalid")
            os.symlink("/etc", os.path.join(work, "evil"))
            subprocess.run(["git", "add", "-A"], cwd=work, env=env,
                           check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "evil"], cwd=work,
                           env=env, check=True, capture_output=True)
            subprocess.run(["git", "push", "origin", "main"], cwd=work,
                           env=env, check=True, capture_output=True)
            with self.assertRaises(seed.SeedError):
                seed.make_git_seed(bare, token)(tmp)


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
