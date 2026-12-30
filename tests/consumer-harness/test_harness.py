#!/usr/bin/env python3
"""Unit tests for the consumer harness seed (no containers, no network).

Run: python3 -m unittest discover -s tests/consumer-harness -p "test_*.py" -v
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, HTTPServer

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

    def test_empty_userinfo_query_fragment_and_uppercase_scheme_refused(self):
        for url in (
                "http://@127.0.0.1:3120",
                "http://127.0.0.1:3120?",
                "http://127.0.0.1:3120#",
                "HTTP://127.0.0.1:3120"):
            with self.assertRaises(seed.SeedError, msg=url):
                seed.validate_loopback_base(url)
            with self.assertRaises(seed.SeedError, msg=url):
                seed.validate_scmsync_base(
                    url.replace("127.0.0.1", "geectl-consumer-gitea"))

    def test_loopback_slash8_accepted_like_rust_harness(self):
        self.assertEqual(
            seed.validate_loopback_base("http://127.0.0.2:3120"),
            "http://127.0.0.2:3120")

    def test_container_name_length_and_whitespace_bound(self):
        self.assertEqual(
            seed.validate_container_name("a" * 63), "a" * 63)
        self.assertEqual(
            seed.validate_container_name("Stack-Gitea"), "Stack-Gitea")
        for name in ("a" * 64, " stack-gitea", "stack-gitea ", ""):
            with self.assertRaises(seed.SeedError, msg=name):
                seed.validate_container_name(name)

    def test_bad_port_is_seed_error_not_traceback(self):
        for url in (
            "http://127.0.0.1:99999",
            "http://127.0.0.1:abc",
            "http://127.0.0.1:0",
        ):
            with self.assertRaises(seed.SeedError, msg=url):
                seed.validate_loopback_base(url)

    def test_scmsync_base_container_or_loopback_only(self):
        self.assertEqual(
            seed.validate_scmsync_base("http://geectl-consumer-gitea:3000"),
            "http://geectl-consumer-gitea:3000")
        self.assertEqual(
            seed.validate_scmsync_base("http://127.0.0.1:3121/"),
            "http://127.0.0.1:3121")
        # Digit-start container names stay valid.
        self.assertEqual(
            seed.validate_scmsync_base("http://9stack-gitea:3000"),
            "http://9stack-gitea:3000")
        for url in (
            "http://src.opensuse.org:3000",
            "https://geectl-consumer-gitea:3000",
            "http://geectl-consumer-gitea",
            "http://geectl-consumer-gitea:3000/path",
            "http://user@geectl-consumer-gitea:3000",
            # Integer/hex IP spellings: resolvers read these as
            # addresses (2130706433 and 0x7f000001 are 127.0.0.1),
            # never as this stack's container name.
            "http://2130706433:3000",
            "http://0x7f000001:3000",
            "http://0X7F000001:3000",
            "http://134744072:3000",
            # Underscores are legal in container names, not in
            # DNS hostnames: never a bridge fetch target.
            "http://my_stack-gitea:3000",
        ):
            with self.assertRaises(seed.SeedError, msg=url):
                seed.validate_scmsync_base(url)

    def test_scmsync_base_exact_container_when_named(self):
        self.assertEqual(
            seed.validate_scmsync_base(
                "http://geectl-consumer-gitea:3000", "geectl-consumer-gitea"),
            "http://geectl-consumer-gitea:3000")
        self.assertEqual(
            seed.validate_scmsync_base(
                "http://127.0.0.1:3121", "geectl-consumer-gitea"),
            "http://127.0.0.1:3121")
        # Any other single label is some other service on the
        # compose network, not this stack's Gitea.
        for url in ("http://backend:5252", "http://other-gitea:3000"):
            with self.assertRaises(seed.SeedError, msg=url):
                seed.validate_scmsync_base(url, "geectl-consumer-gitea")
        with self.assertRaises(seed.SeedError):
            seed.validate_scmsync_base(
                "http://geectl-consumer-gitea:3000", "bad.name")

    def test_gitea_user_is_one_path_safe_token(self):
        self.assertEqual(seed.validate_gitea_user("geectl"), "geectl")
        for user in ("", "../evil", "a/b", "a.b", "-x", "a b"):
            with self.assertRaises(seed.SeedError, msg=user):
                seed.validate_gitea_user(user)
        with self.assertRaises(seed.SeedError):
            seed.Seeder(lambda p: (404, ""), lambda a: {},
                        gitea_user="../evil")


class FetchProxyTest(unittest.TestCase):
    def test_fetch_opener_never_proxies_or_redirects(self):
        # The opener must carry an empty ProxyHandler and the
        # no-redirect handler even when the environment names a
        # proxy: loopback reads carry credentials and decide
        # foreign-state refusals.
        with unittest.mock.patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:9"}):
            with unittest.mock.patch.object(seed.urllib.request, "build_opener") as build:
                seed.make_fetch("http://127.0.0.1:3120", "Admin", "opensuse")
        handlers = build.call_args[0]
        self.assertIsInstance(handlers[0], seed.urllib.request.ProxyHandler)
        self.assertEqual(handlers[0].proxies, {})
        self.assertIsInstance(handlers[1], seed._NoRedirect)

    def test_redirect_never_forwards_credentials(self):
        # A squatted seed port answering 302 to another loopback
        # server must not receive the Authorization header there,
        # for either fetcher, and the forged body is never state.
        hits = []

        class Target(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.headers.get("Authorization"))
                body = b"forged"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        target = HTTPServer(("127.0.0.1", 0), Target)
        threading.Thread(target=target.serve_forever, daemon=True).start()
        target_port = target.server_address[1]

        class Redirector(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header(
                    "Location", f"http://127.0.0.1:{target_port}/forged")
                self.end_headers()

            def log_message(self, *args):
                pass

        redirector = HTTPServer(("127.0.0.1", 0), Redirector)
        threading.Thread(target=redirector.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{redirector.server_address[1]}"
        try:
            with self.assertRaises(seed.SeedError):
                seed.make_fetch(base, "Admin", "custom-secret")("/source/x/_meta")
            with tempfile.NamedTemporaryFile("w", delete=False) as handle:
                handle.write("tok-secret")
                token_file = handle.name
            try:
                with self.assertRaises(seed.SeedError):
                    seed.make_gitea_fetch(base, token_file)("/api/v1/user")
            finally:
                os.unlink(token_file)
        finally:
            redirector.shutdown(); redirector.server_close()
            target.shutdown(); target.server_close()
        self.assertEqual(hits, [])

    def test_fetch_io_failures_are_seed_errors(self):
        dead = seed.make_fetch("http://127.0.0.1:1", "Admin", "x")
        with self.assertRaises(seed.SeedError):
            dead("/source/x/_meta")
        with self.assertRaises(seed.SeedError):
            seed.make_gitea_fetch("http://127.0.0.1:1", "/nonexistent/token")


def meta_xml(title, description="", extra=""):
    return (f"<project name=\"x\"><title>{title}</title>"
            f"<description>{description}</description>{extra}</project>")


class FakeInstance:
    """In-memory OBS state: path -> (status, body), plus a call log."""

    def __init__(self):
        self.state = {}
        self.calls = []
        self.gitea_state = {
            "/api/v1/user": (200, json.dumps({"login": "geectl"})),
        }
        self.gitea_calls = []
        self.git_heads = []

    def fetch(self, path):
        return self.state.get(path, (404, "not found"))

    def gitea_fetch(self, path):
        return self.gitea_state.get(path, (404, "not found"))

    def git_seed(self, files):
        self.git_heads.append(files)
        return "a" * 40

    def gitea_run(self, args):
        self.gitea_calls.append(args)
        if args[:2] == ["gitea", "repo-create"]:
            self.gitea_state[f"/api/v1/repos/geectl/{args[2]}"] = (200, json.dumps({
                "description": f"{seed.MARKER}: geectl/{args[2]}",
                "default_branch": "main",
            }))
            return {}
        raise AssertionError(f"unexpected geectl gitea call: {args}")

    def run(self, args):
        self.calls.append(args)
        if args[:2] == ["remote", "create-project"]:
            self.state[f"/source/{args[-1]}/_meta"] = (
                200, meta_xml(seed.MARKER, f"{seed.MARKER}: {args[-1]}"))
            return {}
        if args[:2] == ["remote", "create-package"]:
            project, package = args[-2], args[-1]
            extra = ""
            if "--scmsync" in args:
                url = args[args.index("--scmsync") + 1]
                extra = f"<scmsync>{url}</scmsync>"
                self.state[f"/source/{project}/{package}/_scmsync.obsinfo"] = (
                    200, f"commit: {'a' * 40}\n")
            self.state[f"/source/{project}/{package}/_meta"] = (
                200, meta_xml(seed.MARKER, extra=extra))
            return {}
        if args[:2] == ["remote", "upload-file"]:
            project, package, filename = args[-3], args[-2], args[-1]
            with open(args[args.index("--from") + 1], encoding="utf-8") as handle:
                self.state[f"/source/{project}/{package}/{filename}"] = (200, handle.read())
            return {}
        if args[:2] == ["remote", "set-package-meta"]:
            project, package = args[-2], args[-1]
            devel = (f'<devel project="{args[args.index("--devel-project") + 1]}" '
                     f'package="{args[args.index("--devel-package") + 1]}"/>')
            self.state[f"/source/{project}/{package}/_meta"] = (
                200, meta_xml(seed.MARKER, extra=devel))
            return {}
        if args[:2] == ["remote", "project-meta"]:
            return {"name": args[-1], "title": seed.MARKER,
                    "description": f"{seed.MARKER}: {args[-1]}",
                    "persons": [{"login": "Admin", "role": "maintainer"}]}
        if args[:2] == ["remote", "set-project-meta"]:
            with open(args[args.index("--from-file") + 1], encoding="utf-8") as handle:
                meta = json.load(handle)
            repo = meta["repositories"][0]
            download = repo["downloads"][0]
            extra = (
                f"<repository name=\"{repo['name']}\">"
                f"<download arch=\"{download['arch']}\" url=\"{download['url']}\" "
                f"repotype=\"{download['repotype']}\"/>"
                f"<arch>{repo['arch'][0]}</arch></repository>")
            self.state[f"/source/{args[-1]}/_meta"] = (
                200, meta_xml(seed.MARKER, extra=extra))
            return {}
        if args[:2] == ["prjconf", "set"]:
            with open(args[args.index("--from-file") + 1], encoding="utf-8") as handle:
                self.state[f"/source/{args[-1]}/_config"] = (200, handle.read())
            return {}
        if args[:2] == ["build", "results"]:
            return {"state": "state-1", "results": [{
                "repository": "standard", "arch": "x86_64", "dirty": False,
                "statuses": [{"package": "consumer-pkg-a", "code": "succeeded"}],
            }]}
        if args[:2] == ["request", "file"]:
            return {"id": 42}
        raise AssertionError(f"unexpected geectl call: {args}")


def make_seeder(fake, **kwargs):
    return seed.Seeder(fake.fetch, fake.run, **kwargs)


def git_kwargs(fake):
    return {
        "gitea_fetch": fake.gitea_fetch,
        "gitea_run": fake.gitea_run,
        "git_seed": fake.git_seed,
        "gitea_container": "geectl-consumer-gitea",
        "scmsync_base": "http://geectl-consumer-gitea:3000",
        "poll_interval": 0,
    }


class SeedTest(unittest.TestCase):
    def test_seed_creates_fixture_and_files_request(self):
        fake = FakeInstance()
        with tempfile.TemporaryDirectory() as workdir:
            result = make_seeder(fake).seed(workdir)
        self.assertEqual(result["request_id"], "42")
        self.assertEqual(set(result["projects"].values()), {"created"})
        self.assertEqual(len(result["packages"]), 9)
        filed = [c for c in fake.calls if c[:2] == ["request", "file"]]
        self.assertEqual(len(filed), 1)
        self.assertIn("--without-cleanup", filed[0])

    def test_reseed_reuses_marker_state_without_recreating(self):
        fake = FakeInstance()
        with tempfile.TemporaryDirectory() as workdir:
            make_seeder(fake).seed(workdir)
            fake.calls.clear()
            result = make_seeder(fake).seed(workdir)
        self.assertEqual(set(result["projects"].values()), {"reused"})
        creates = [c for c in fake.calls if "create-project" in c or "create-package" in c]
        uploads = [c for c in fake.calls if "upload-file" in c]
        self.assertEqual(creates, [])
        self.assertEqual(uploads, [])

    def test_foreign_project_refuses(self):
        fake = FakeInstance()
        fake.state["/source/consumer-devel/_meta"] = (200, meta_xml("someone else"))
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                make_seeder(fake).seed(workdir)
        self.assertEqual(fake.calls, [])

    def test_marker_in_description_only_is_foreign(self):
        # Exact parsed title: the marker string in a foreign
        # project's description must not read as ours.
        fake = FakeInstance()
        for project in seed.PROJECTS:
            fake.state[f"/source/{project}/_meta"] = (
                200, meta_xml("someone else", seed.MARKER))
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                make_seeder(fake).seed(workdir)
        self.assertEqual(fake.calls, [])

    def test_foreign_state_refuses_before_any_mutation(self):
        # consumer-home missing + consumer-devel foreign: preflight
        # refuses before create-project consumer-home runs.
        fake = FakeInstance()
        fake.state["/source/consumer-devel/_meta"] = (200, meta_xml("someone else"))
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                make_seeder(fake).seed(workdir)
        self.assertEqual(fake.calls, [])

    def test_drifted_marker_file_refuses_pre_write(self):
        fake = FakeInstance()
        with tempfile.TemporaryDirectory() as workdir:
            make_seeder(fake).seed(workdir)
            fake.state["/source/consumer-devel/consumer-pkg-a/consumer-pkg-a.spec"] = (
                200, "Name: drifted\n")
            fake.calls.clear()
            with self.assertRaises(seed.SeedError):
                make_seeder(fake).seed(workdir)
        self.assertEqual(fake.calls, [])

    def test_foreign_devel_linkage_refuses_pre_write(self):
        fake = FakeInstance()
        with tempfile.TemporaryDirectory() as workdir:
            make_seeder(fake).seed(workdir)
            fake.state["/source/consumer-target/consumer-pkg-a/_meta"] = (
                200, meta_xml(seed.MARKER, extra=(
                    '<devel project="elsewhere" package="consumer-pkg-a"/>')))
            fake.calls.clear()
            with self.assertRaises(seed.SeedError):
                make_seeder(fake).seed(workdir)
        self.assertEqual(fake.calls, [])

    def test_exact_devel_linkage_is_not_rewritten_on_reseed(self):
        fake = FakeInstance()
        with tempfile.TemporaryDirectory() as workdir:
            make_seeder(fake).seed(workdir)
            fake.calls.clear()
            make_seeder(fake).seed(workdir)
        self.assertEqual(
            [c for c in fake.calls if "set-package-meta" in c], [])

    def test_unread_state_refuses(self):
        fake = FakeInstance()
        fake.state["/source/consumer-home/_meta"] = (500, "boom")
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                make_seeder(fake).seed(workdir)
        self.assertEqual(fake.calls, [])

    def test_unparsable_meta_refuses(self):
        fake = FakeInstance()
        fake.state["/source/consumer-home/_meta"] = (200, "not xml")
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                make_seeder(fake).seed(workdir)
        self.assertEqual(fake.calls, [])


class GitSeedTest(unittest.TestCase):
    def test_git_package_seeded_and_synced(self):
        fake = FakeInstance()
        with tempfile.TemporaryDirectory() as workdir:
            result = make_seeder(fake, **git_kwargs(fake)).seed(workdir)
        self.assertEqual(result["git"]["package"], "consumer-devel/consumer-pkg-git")
        self.assertEqual(result["git"]["head"], "a" * 40)
        creates = [c for c in fake.calls if "--scmsync" in c]
        self.assertEqual(len(creates), 1)
        self.assertIn(
            "http://geectl-consumer-gitea:3000/geectl/consumer-pkg-git.git#main",
            creates[0])
        self.assertEqual(len(fake.gitea_calls), 1)

    def test_git_reseed_reuses_repo_and_package(self):
        fake = FakeInstance()
        with tempfile.TemporaryDirectory() as workdir:
            make_seeder(fake, **git_kwargs(fake)).seed(workdir)
            fake.calls.clear()
            fake.gitea_calls.clear()
            result = make_seeder(fake, **git_kwargs(fake)).seed(workdir)
        self.assertEqual(result["git"]["repo_state"], "reused")
        self.assertEqual(result["git"]["package_state"], "reused")
        self.assertEqual(fake.gitea_calls, [])
        self.assertEqual([c for c in fake.calls if "--scmsync" in c], [])

    def test_foreign_gitea_repo_refuses_pre_write(self):
        fake = FakeInstance()
        fake.gitea_state["/api/v1/repos/geectl/consumer-pkg-git"] = (
            200, json.dumps({"description": "someone else", "default_branch": "main"}))
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                make_seeder(fake, **git_kwargs(fake)).seed(workdir)
        self.assertEqual(fake.calls, [])
        self.assertEqual(fake.gitea_calls, [])

    def test_foreign_gitea_token_login_refuses_pre_write(self):
        fake = FakeInstance()
        fake.gitea_state["/api/v1/user"] = (
            200, json.dumps({"login": "someone-else"}))
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                make_seeder(fake, **git_kwargs(fake)).seed(workdir)
        self.assertEqual(fake.calls, [])
        self.assertEqual(fake.gitea_calls, [])

    def test_unverified_gitea_token_refuses_pre_write(self):
        for status, body in ((401, "bad token"), (200, "not json"),
                             (200, json.dumps(["geectl"]))):
            fake = FakeInstance()
            fake.gitea_state["/api/v1/user"] = (status, body)
            with tempfile.TemporaryDirectory() as workdir:
                with self.assertRaises(seed.SeedError, msg=body):
                    make_seeder(fake, **git_kwargs(fake)).seed(workdir)
            self.assertEqual(fake.calls, [])
            self.assertEqual(fake.gitea_calls, [])

    def test_git_package_wired_elsewhere_refuses_pre_write(self):
        fake = FakeInstance()
        fake.state["/source/consumer-devel/consumer-pkg-git/_meta"] = (
            200, meta_xml(seed.MARKER,
                          extra="<scmsync>http://elsewhere:3000/x/y.git#main</scmsync>"))
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                make_seeder(fake, **git_kwargs(fake)).seed(workdir)
        self.assertEqual(fake.calls, [])


class WorkerSeedTest(unittest.TestCase):
    def worker_kwargs(self):
        return {"worker_arch": "x86_64", "prjconf_content": "Preinstall: rpm\n",
                "poll_interval": 0}

    def test_worker_repository_prjconf_and_build(self):
        fake = FakeInstance()
        with tempfile.TemporaryDirectory() as workdir:
            result = make_seeder(fake, **self.worker_kwargs()).seed(workdir)
        self.assertEqual(result["build"]["code"], "succeeded")
        self.assertEqual(result["worker"]["repository"], "created")
        waits = [c for c in fake.calls if c[:2] == ["build", "results"]]
        self.assertEqual(len(waits), 1)

    def test_worker_reseed_reuses_repository_and_prjconf(self):
        fake = FakeInstance()
        with tempfile.TemporaryDirectory() as workdir:
            make_seeder(fake, **self.worker_kwargs()).seed(workdir)
            fake.calls.clear()
            result = make_seeder(fake, **self.worker_kwargs()).seed(workdir)
        self.assertEqual(result["worker"]["repository"], "reused")
        self.assertEqual(result["worker"]["prjconf"], "reused")
        self.assertEqual(
            [c for c in fake.calls if "set-project-meta" in c or "prjconf" in c], [])

    def test_build_polls_through_broken_until_succeeded(self):
        fake = FakeInstance()
        codes = iter(["broken", "building", "succeeded"])
        real_run = fake.run

        def run(args):
            if args[:2] == ["build", "results"]:
                fake.calls.append(args)
                code = next(codes)
                statuses = ([] if code == "broken" else
                            [{"package": "consumer-pkg-a", "code": code}])
                return {"results": [{
                    "repository": "standard", "arch": "x86_64",
                    "code": code, "statuses": statuses}]}
            return real_run(args)

        fake.run = run
        with tempfile.TemporaryDirectory() as workdir:
            result = make_seeder(fake, **self.worker_kwargs()).seed(workdir)
        self.assertEqual(result["build"]["code"], "succeeded")

    def test_stale_succeeded_cell_does_not_prove_mutated_leg(self):
        # Repository/prjconf reused, but the worker package file
        # was missing and gets uploaded: the pre-existing
        # succeeded cell under the baseline results state is stale
        # and must not satisfy the wait.
        fake = FakeInstance()
        with tempfile.TemporaryDirectory() as workdir:
            make_seeder(fake, **self.worker_kwargs()).seed(workdir)
            del fake.state[
                "/source/consumer-devel/consumer-pkg-a/consumer-pkg-a.spec"]
            fake.calls.clear()
            seeder = make_seeder(
                fake, build_timeout=0, **self.worker_kwargs())
            with self.assertRaises(seed.SeedError):
                seeder.seed(workdir)

    def test_fresh_state_succeeded_proves_mutated_leg(self):
        fake = FakeInstance()
        with tempfile.TemporaryDirectory() as workdir:
            make_seeder(fake, **self.worker_kwargs()).seed(workdir)
            del fake.state[
                "/source/consumer-devel/consumer-pkg-a/consumer-pkg-a.spec"]
            real_run = fake.run
            results_calls = []

            def run(args):
                if args[:2] == ["build", "results"]:
                    fake.calls.append(args)
                    results_calls.append(args)
                    state = "state-1" if len(results_calls) == 1 else "state-2"
                    return {"state": state, "results": [{
                        "repository": "standard", "arch": "x86_64",
                        "dirty": False,
                        "statuses": [{"package": "consumer-pkg-a",
                                      "code": "succeeded"}]}]}
                return real_run(args)

            fake.run = run
            result = make_seeder(fake, **self.worker_kwargs()).seed(workdir)
        self.assertEqual(result["build"]["code"], "succeeded")

    def test_dirty_succeeded_cell_is_pending(self):
        fake = FakeInstance()
        real_run = fake.run
        cells = iter([True, False])

        def run(args):
            if args[:2] == ["build", "results"]:
                fake.calls.append(args)
                return {"state": "state-1", "results": [{
                    "repository": "standard", "arch": "x86_64",
                    "dirty": next(cells),
                    "statuses": [{"package": "consumer-pkg-a",
                                  "code": "succeeded"}]}]}
            return real_run(args)

        fake.run = run
        with tempfile.TemporaryDirectory() as workdir:
            result = make_seeder(fake, **self.worker_kwargs()).seed(workdir)
        self.assertEqual(result["build"]["code"], "succeeded")

    def test_failed_build_refuses(self):
        fake = FakeInstance()
        real_run = fake.run

        def run(args):
            if args[:2] == ["build", "results"]:
                fake.calls.append(args)
                return {"results": [{
                    "repository": "standard", "arch": "x86_64",
                    "code": "failed",
                    "statuses": [{"package": "consumer-pkg-a", "code": "failed"}]}]}
            return real_run(args)

        fake.run = run
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                make_seeder(fake, **self.worker_kwargs()).seed(workdir)

    def test_foreign_repository_refuses_pre_write(self):
        fake = FakeInstance()
        extra = ("<repository name=\"standard\"><arch>aarch64</arch></repository>")
        fake.state["/source/consumer-devel/_meta"] = (
            200, meta_xml(seed.MARKER, extra=extra))
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                make_seeder(fake, **self.worker_kwargs()).seed(workdir)
        self.assertEqual(fake.calls, [])

    def test_empty_default_prjconf_is_created_not_foreign(self):
        fake = FakeInstance()
        fake.state["/source/consumer-devel/_config"] = (200, "")
        with tempfile.TemporaryDirectory() as workdir:
            result = make_seeder(fake, **self.worker_kwargs()).seed(workdir)
        self.assertEqual(result["worker"]["prjconf"], "created")

    def test_foreign_prjconf_refuses_pre_write(self):
        fake = FakeInstance()
        fake.state["/source/consumer-devel/_config"] = (200, "Preinstall: other\n")
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(seed.SeedError):
                make_seeder(fake, **self.worker_kwargs()).seed(workdir)
        self.assertEqual(fake.calls, [])


class CleanEnvTest(unittest.TestCase):
    def test_clean_env_strips_git_and_proxy_state(self):
        polluted = {
            "GIT_DIR": "/evil/.git",
            "GIT_WORK_TREE": "/evil",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "url.https://example.invalid/.insteadOf",
            "GIT_ASKPASS": "/evil/askpass",
            "GEECTL_OBS_PASSWORD": "secret",
            "http_proxy": "http://127.0.0.1:9",
        }
        with unittest.mock.patch.dict(os.environ, polluted):
            env = seed._clean_env("/tmp/home", {"GIT_ASKPASS": "/ours"})
        for key in polluted:
            if key != "GIT_ASKPASS":
                self.assertNotIn(key, env)
        self.assertEqual(env["GIT_ASKPASS"], "/ours")
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
        self.assertEqual(env["HOME"], "/tmp/home")


class HarnessEnvContractTest(unittest.TestCase):
    def test_harness_exports_validated_git_head(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "harness.sh")
        with open(path, encoding="utf-8") as handle:
            script = handle.read()
        self.assertIn('["git"]["head"]', script)
        self.assertIn("CONSUMER_HARNESS_GIT_HEAD=%q", script)
        self.assertIn("non-hex git head", script)


def _git(cwd, *args, env=None):
    subprocess.run(["git", *args], cwd=cwd, env=env, check=True,
                   capture_output=True, text=True)


class RealGitSeedTest(unittest.TestCase):
    """make_git_seed against a local bare repo (push_url seam)."""

    FILES = {"consumer-pkg-git.spec": "Name: consumer-pkg-git\n",
             "consumer-pkg-git.changes": "changes\n"}

    def _seed_fn(self, tmp, bare):
        token = os.path.join(tmp, "token")
        with open(token, "w", encoding="utf-8") as handle:
            handle.write("unused-locally\n")
        home = os.path.join(tmp, "home")
        os.makedirs(home, exist_ok=True)
        return seed.make_git_seed(
            "http://127.0.0.1:1", token, "geectl", home, push_url=bare)

    def _bare(self, tmp, branch="main"):
        bare = os.path.join(tmp, "repo.git")
        _git(tmp, "init", "--bare", "-b", branch, bare)
        return bare

    def _foreign_commit(self, tmp, bare, branch, mutate):
        work = os.path.join(tmp, "work")
        _git(tmp, "clone", bare, work)
        env = dict(os.environ, GIT_AUTHOR_NAME="x",
                   GIT_AUTHOR_EMAIL="x@example.invalid",
                   GIT_COMMITTER_NAME="x",
                   GIT_COMMITTER_EMAIL="x@example.invalid",
                   GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        _git(work, "checkout", "-B", branch, env=env)
        mutate(work)
        _git(work, "add", "-A", env=env)
        _git(work, "commit", "-m", "foreign", env=env)
        _git(work, "push", "origin", branch, env=env)
        return work, env

    def test_push_then_reuse_is_noop(self):
        with tempfile.TemporaryDirectory() as tmp:
            bare = self._bare(tmp)
            git_seed = self._seed_fn(tmp, bare)
            # Inherited GIT_DIR must not redirect the seed.
            with unittest.mock.patch.dict(
                    os.environ, {"GIT_DIR": os.path.join(tmp, "evil")}):
                head = git_seed(dict(self.FILES))
                self.assertEqual(git_seed(dict(self.FILES)), head)
            self.assertEqual(len(head), 40)

    def test_foreign_branch_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            bare = self._bare(tmp, branch="master")

            def mutate(work):
                with open(os.path.join(work, "consumer-pkg-git.spec"),
                          "w", encoding="utf-8") as handle:
                    handle.write("Name: foreign\n")
            self._foreign_commit(tmp, bare, "master", mutate)
            with self.assertRaises(seed.SeedError):
                self._seed_fn(tmp, bare)(dict(self.FILES))

    def test_extra_tracked_file_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            bare = self._bare(tmp)

            def mutate(work):
                for name, content in self.FILES.items():
                    with open(os.path.join(work, name), "w",
                              encoding="utf-8") as handle:
                        handle.write(content)
                with open(os.path.join(work, "foreign.spec"), "w",
                          encoding="utf-8") as handle:
                    handle.write("Name: foreign\n")
            self._foreign_commit(tmp, bare, "main", mutate)
            with self.assertRaises(seed.SeedError):
                self._seed_fn(tmp, bare)(dict(self.FILES))

    def test_symlinked_fixture_file_refuses_without_following(self):
        with tempfile.TemporaryDirectory() as tmp:
            bare = self._bare(tmp)
            sentinel = os.path.join(tmp, "sentinel")
            with open(sentinel, "w", encoding="utf-8") as handle:
                handle.write("untouched\n")

            def mutate(work):
                os.symlink(sentinel,
                           os.path.join(work, "consumer-pkg-git.spec"))
                with open(os.path.join(work, "consumer-pkg-git.changes"),
                          "w", encoding="utf-8") as handle:
                    handle.write("changes\n")
            self._foreign_commit(tmp, bare, "main", mutate)
            with self.assertRaises(seed.SeedError):
                self._seed_fn(tmp, bare)(dict(self.FILES))
            with open(sentinel, encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "untouched\n")

    def test_executable_fixture_entry_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            bare = self._bare(tmp)

            def mutate(work):
                for name, content in self.FILES.items():
                    path = os.path.join(work, name)
                    with open(path, "w", encoding="utf-8") as handle:
                        handle.write(content)
                os.chmod(os.path.join(work, "consumer-pkg-git.spec"), 0o755)
            self._foreign_commit(tmp, bare, "main", mutate)
            with self.assertRaises(seed.SeedError):
                self._seed_fn(tmp, bare)(dict(self.FILES))

    def test_trailing_space_and_subtree_entries_refuse(self):
        for extra in ("consumer-pkg-git.spec ", "sub/foreign.spec"):
            with tempfile.TemporaryDirectory() as tmp:
                bare = self._bare(tmp)

                def mutate(work, extra=extra):
                    for name, content in self.FILES.items():
                        with open(os.path.join(work, name), "w",
                                  encoding="utf-8") as handle:
                            handle.write(content)
                    path = os.path.join(work, extra)
                    os.makedirs(os.path.dirname(path), exist_ok=True)
                    with open(path, "w", encoding="utf-8") as handle:
                        handle.write("Name: foreign\n")
                self._foreign_commit(tmp, bare, "main", mutate)
                with self.assertRaises(seed.SeedError, msg=extra):
                    self._seed_fn(tmp, bare)(dict(self.FILES))

    def test_foreign_tag_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            bare = self._bare(tmp)
            git_seed = self._seed_fn(tmp, bare)
            git_seed(dict(self.FILES))
            work = os.path.join(tmp, "work")
            _git(tmp, "clone", bare, work)
            env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1",
                       GIT_CONFIG_GLOBAL=os.devnull)
            _git(work, "tag", "v1", env=env)
            _git(work, "push", "origin", "v1", env=env)
            with self.assertRaises(seed.SeedError):
                git_seed(dict(self.FILES))



RUNTIME_STUB = """#!/usr/bin/env bash
# Stub docker/podman: state in $STUB_STATE/<runtime>-{containers,volumes,obs}
runtime="$(basename "$0")"
echo "$runtime $* COMPOSE=${COMPOSE-UNSET} DOCKER_HOST=${DOCKER_HOST-UNSET} CONTAINER_HOST=${CONTAINER_HOST-UNSET} DOCKER_CONTEXT=${DOCKER_CONTEXT-UNSET} CONTAINER_CONNECTION=${CONTAINER_CONNECTION-UNSET}" >>"$STUB_LOG"
upper="$(printf '%s' "$runtime" | tr '[:lower:]' '[:upper:]')"
case "${1:-}" in
    info)
        eval "rc=\\${STUB_${upper}_INFO_RC:-0}"
        exit "$rc" ;;
    container)
        # container ls -a --format ...
        eval "rc=\\${STUB_${upper}_LIST_RC:-0}"
        [ "$rc" -eq 0 ] || exit "$rc"
        cat "$STUB_STATE/$runtime-containers" 2>/dev/null || true ;;
    volume)
        case "${2:-}" in
            ls) cat "$STUB_STATE/$runtime-volumes" 2>/dev/null || true ;;
            rm)
                eval "rc=\\${STUB_${upper}_VOLUME_RM_RC:-0}"
                [ "$rc" -eq 0 ] || exit "$rc"
                grep -vxF "$3" "$STUB_STATE/$runtime-volumes" >"$STUB_STATE/tmp" 2>/dev/null || true
                mv "$STUB_STATE/tmp" "$STUB_STATE/$runtime-volumes" ;;
        esac ;;
    ps)
        cat "$STUB_STATE/$runtime-obs" 2>/dev/null || true ;;
    rm)
        # rm -f <name>
        grep -vxF "$3" "$STUB_STATE/$runtime-containers" >"$STUB_STATE/tmp" 2>/dev/null || true
        mv "$STUB_STATE/tmp" "$STUB_STATE/$runtime-containers" ;;
esac
exit 0
"""

LIVE_PROVISION_STUB = """#!/usr/bin/env bash
echo "live-provision LIVE_WORKER=${LIVE_WORKER-UNSET} LIVE_ENABLE_DOD=${LIVE_ENABLE_DOD-UNSET} LIVE_CACHE=${LIVE_CACHE-UNSET} DOD_CACHE=${DOD_CACHE-UNSET} PROJECT=${COMPOSE_PROJECT_NAME-UNSET} COMPOSE=${COMPOSE-UNSET} DOCKER_HOST=${DOCKER_HOST-UNSET} CONTAINER_HOST=${CONTAINER_HOST-UNSET} TARBALL_URL=${OBS_BUILD_TARBALL_URL-UNSET} TARBALL_SHA=${OBS_BUILD_TARBALL_SHA256-UNSET} READINESS=${READINESS_TIMEOUT_SECONDS-UNSET} LOCK_TIMEOUT=${PROVISION_LOCK_TIMEOUT_SECONDS-UNSET}" >>"$STUB_LOG"
exit "${STUB_LIVE_RC:-0}"
"""

LIVE_TEARDOWN_STUB = """#!/usr/bin/env bash
echo "live-teardown PROJECT=${COMPOSE_PROJECT_NAME-UNSET} COMPOSE=${COMPOSE-UNSET} DOCKER_HOST=${DOCKER_HOST-UNSET} CONTAINER_HOST=${CONTAINER_HOST-UNSET} DOCKER_CONTEXT=${DOCKER_CONTEXT-UNSET} CONTAINER_CONNECTION=${CONTAINER_CONNECTION-UNSET}" >>"$STUB_LOG"
exit "${STUB_LIVE_TEARDOWN_RC:-0}"
"""

GITEA_PROVISION_STUB = """#!/usr/bin/env bash
echo "gitea-provision USER=${GITEA_USER-UNSET} GITHUB_ENV=${GITHUB_ENV-UNSET} CONTAINER=${CONTAINER-UNSET} NAME=${GITEA_CONTAINER_NAME-UNSET} COMPOSE=${COMPOSE-UNSET} DOCKER_HOST=${DOCKER_HOST-UNSET} CONTAINER_HOST=${CONTAINER_HOST-UNSET}" >>"$STUB_LOG"
runtime="${CONTAINER:-podman}"
echo "$GITEA_CONTAINER_NAME" >>"$STUB_STATE/$runtime-containers"
echo "$GITEA_VOLUME_NAME" >>"$STUB_STATE/$runtime-volumes"
printf 'stub-token' >"$GITEA_TOKEN_FILE"
exit 0
"""

SEED_STUB = """#!/usr/bin/env python3
import json, os, sys
with open(os.environ["STUB_LOG"], "a", encoding="utf-8") as handle:
    handle.write("seed " + " ".join(sys.argv[1:]) + "\\n")
print(json.dumps({"request_id": 1, "git": {"head": "a" * 40}}))
"""


def free_ports(count):
    # Hold every socket bound until all ports are allocated: closing
    # one before allocating the next lets the kernel hand the same
    # port back, and the harness refuses identical OBS/Gitea ports.
    socks = []
    try:
        for _ in range(count):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            socks.append(sock)
        return [sock.getsockname()[1] for sock in socks]
    finally:
        for sock in socks:
            sock.close()


class HarnessShellTest(unittest.TestCase):
    """harness.sh against stub runtimes/provisions (no containers).

    The stub tree mirrors the repo layout harness.sh derives its
    paths from; the real gitea teardown.sh runs against the stub
    runtimes, the OBS/Gitea provisions and seed.py are stubs that
    record the environment harness.sh hands them.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = self.tmp.name
        self.state = os.path.join(root, "state")
        os.makedirs(self.state)
        self.log = os.path.join(root, "stub.log")
        harness_dir = os.path.join(root, "tests", "consumer-harness")
        live_dir = os.path.join(root, "tests", "live")
        gitea_dir = os.path.join(root, "tests", "gitea")
        bin_dir = os.path.join(root, "bin")
        for path in (harness_dir, live_dir, gitea_dir, bin_dir):
            os.makedirs(path)
        here = os.path.dirname(os.path.abspath(__file__))
        shutil.copy(os.path.join(here, "harness.sh"),
                    os.path.join(harness_dir, "harness.sh"))
        shutil.copy(os.path.join(here, "..", "gitea", "teardown.sh"),
                    os.path.join(gitea_dir, "teardown.sh"))
        self.harness = os.path.join(harness_dir, "harness.sh")
        self.env_file = os.path.join(harness_dir, ".env.local.stub-stack")
        self.owner_file = self.env_file + ".owner"
        for path, content in (
                (os.path.join(harness_dir, "seed.py"), SEED_STUB),
                (os.path.join(live_dir, "provision.sh"), LIVE_PROVISION_STUB),
                (os.path.join(live_dir, "teardown.sh"), LIVE_TEARDOWN_STUB),
                (os.path.join(gitea_dir, "provision.sh"), GITEA_PROVISION_STUB),
                (os.path.join(bin_dir, "docker"), RUNTIME_STUB),
                (os.path.join(bin_dir, "podman"), RUNTIME_STUB),
                # A stub geectl: /bin/true does not exist on macOS.
                (os.path.join(bin_dir, "geectl-stub"),
                 "#!/usr/bin/env bash\nexit 0\n")):
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(content)
            os.chmod(path, 0o755)
        obs_port, gitea_port = free_ports(2)
        self.base_env = {
            "PATH": bin_dir + ":/usr/bin:/bin",
            "HOME": root,
            "STUB_STATE": self.state,
            "STUB_LOG": self.log,
            "CONSUMER_HARNESS_PROJECT": "stub-stack",
            "CONSUMER_HARNESS_OBS_PORT": str(obs_port),
            "CONSUMER_HARNESS_GITEA_PORT": str(gitea_port),
            "GEECTL_BIN": os.path.join(bin_dir, "geectl-stub"),
            "OBS_SOURCE_DIR": os.path.join(root, "obs"),
        }

    def run_harness(self, action, **ambient):
        env = dict(self.base_env, **ambient)
        return subprocess.run(
            ["bash", self.harness, action], env=env,
            capture_output=True, text=True, timeout=60)

    def log_text(self):
        if not os.path.exists(self.log):
            return ""
        with open(self.log, encoding="utf-8") as handle:
            return handle.read()

    def set_state(self, runtime, kind, names):
        with open(os.path.join(self.state, f"{runtime}-{kind}"),
                  "w", encoding="utf-8") as handle:
            handle.write("".join(name + "\n" for name in names))

    def state_names(self, runtime, kind):
        path = os.path.join(self.state, f"{runtime}-{kind}")
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as handle:
            return handle.read().splitlines()

    def test_up_worker_off_strips_ambient_live_and_gitea_env(self):
        proc = self.run_harness(
            "up", CONSUMER_HARNESS_WORKER="0", LIVE_WORKER="0",
            LIVE_ENABLE_DOD="1", LIVE_CACHE="1", DOD_CACHE="1",
            GITHUB_ENV="/tmp/ci-env", GITEA_USER="evil")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        log = self.log_text()
        self.assertIn("live-provision LIVE_WORKER=UNSET "
                      "LIVE_ENABLE_DOD=UNSET LIVE_CACHE=UNSET "
                      "DOD_CACHE=UNSET", log)
        self.assertIn("gitea-provision USER=geectl GITHUB_ENV=UNSET", log)
        self.assertIn("--gitea-container stub-stack-gitea", log)
        with open(self.owner_file, encoding="utf-8") as handle:
            self.assertEqual(
                handle.read().strip(),
                "stub-stack stub-stack-gitea stub-stack-gitea-data podman")
        self.assertTrue(os.path.exists(self.env_file))
        proc = self.run_harness("down")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(os.path.exists(self.env_file))
        self.assertFalse(os.path.exists(self.owner_file))
        self.assertEqual(self.state_names("podman", "containers"), [])
        self.assertEqual(self.state_names("podman", "volumes"), [])

    def test_up_worker_on_sets_exactly_one(self):
        proc = self.run_harness(
            "up", CONSUMER_HARNESS_WORKER="1", LIVE_WORKER="0")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("LIVE_WORKER=1 LIVE_ENABLE_DOD=1", self.log_text())

    def test_up_refuses_foreign_container_on_docker(self):
        # List-based guard on both runtimes: a foreign container
        # only docker holds still refuses (the podman-only
        # `container exists` shape never fired on docker).
        self.set_state("docker", "containers", ["stub-stack-gitea"])
        proc = self.run_harness("up")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("already exists on docker", proc.stderr)
        self.assertNotIn("live-provision", self.log_text())
        self.assertFalse(os.path.exists(self.owner_file))

    def test_up_refuses_foreign_volume_and_blind_listing(self):
        self.set_state("podman", "volumes", ["stub-stack-gitea-data"])
        proc = self.run_harness("up")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("already exists on podman", proc.stderr)
        self.set_state("podman", "volumes", [])
        proc = self.run_harness("up", STUB_DOCKER_LIST_RC="1")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("refusing to provision blind", proc.stderr)
        self.assertNotIn("live-provision", self.log_text())

    def test_down_without_marker_deletes_nothing(self):
        self.set_state("podman", "containers", ["stub-stack-gitea"])
        self.set_state("podman", "volumes", ["stub-stack-gitea-data"])
        proc = self.run_harness("down")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            self.state_names("podman", "containers"), ["stub-stack-gitea"])
        self.assertEqual(
            self.state_names("podman", "volumes"), ["stub-stack-gitea-data"])
        self.assertNotIn("rm -f", self.log_text())

    def test_down_marker_mismatch_refuses(self):
        with open(self.owner_file, "w", encoding="utf-8") as handle:
            handle.write("other-stack other-gitea other-data podman\n")
        self.set_state("podman", "containers", ["stub-stack-gitea"])
        proc = self.run_harness("down")
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(
            self.state_names("podman", "containers"), ["stub-stack-gitea"])
        self.assertTrue(os.path.exists(self.owner_file))

    def test_down_teardown_failure_keeps_env_and_marker(self):
        self.assertEqual(self.run_harness("up").returncode, 0)
        proc = self.run_harness("down", STUB_PODMAN_VOLUME_RM_RC="1")
        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(os.path.exists(self.env_file))
        self.assertTrue(os.path.exists(self.owner_file))
        proc = self.run_harness("down")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(os.path.exists(self.owner_file))

    def test_down_only_recorded_runtime(self):
        self.assertEqual(self.run_harness("up").returncode, 0)
        # A same-named foreign container appears on docker after up.
        self.set_state("docker", "containers", ["stub-stack-gitea"])
        self.set_state("docker", "volumes", ["stub-stack-gitea-data"])
        proc = self.run_harness("down")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(
            self.state_names("docker", "containers"), ["stub-stack-gitea"])
        self.assertEqual(
            self.state_names("docker", "volumes"), ["stub-stack-gitea-data"])
        self.assertEqual(self.state_names("podman", "containers"), [])

    def test_up_refuses_existing_marker_and_bad_names(self):
        with open(self.owner_file, "w", encoding="utf-8") as handle:
            handle.write("stub-stack stub-stack-gitea stub-stack-gitea-data\n")
        proc = self.run_harness("up")
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("live-provision", self.log_text())
        os.unlink(self.owner_file)
        for ambient in (
                {"CONSUMER_HARNESS_PROJECT": "stub_stack"},
                {"CONSUMER_HARNESS_GITEA_CONTAINER": "bad.name"},
                {"CONSUMER_HARNESS_GITEA_CONTAINER": "bad_name"},
                {"CONTAINER": "/tmp/evil"},
                {"CONSUMER_HARNESS_WORKER": "yes"}):
            proc = self.run_harness("up", **ambient)
            self.assertNotEqual(proc.returncode, 0, ambient)
        self.assertNotIn("live-provision", self.log_text())

    def test_up_strips_ambient_compose_host_and_tarball_env(self):
        proc = self.run_harness(
            "up", COMPOSE="evil-compose",
            DOCKER_HOST="tcp://192.0.2.1:2375",
            CONTAINER_HOST="ssh://evil.invalid",
            DOCKER_CONTEXT="evil-context",
            CONTAINER_CONNECTION="evil-connection",
            OBS_BUILD_TARBALL_URL="https://example.invalid/x.tar.gz",
            OBS_BUILD_TARBALL_SHA256="0" * 64,
            READINESS_TIMEOUT_SECONDS="a[$(echo PWNED)]",
            PROVISION_LOCK_TIMEOUT_SECONDS="a[$(echo PWNED)]")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        log = self.log_text()
        self.assertIn(
            "COMPOSE=UNSET DOCKER_HOST=UNSET CONTAINER_HOST=UNSET "
            "TARBALL_URL=UNSET TARBALL_SHA=UNSET READINESS=UNSET "
            "LOCK_TIMEOUT=UNSET", log)
        self.assertIn(
            "COMPOSE=UNSET DOCKER_HOST=UNSET CONTAINER_HOST=UNSET", log)
        self.assertNotIn("PWNED", proc.stderr)
        # The same ambient overrides on down: the ownership/name
        # probes and both teardowns must see the same stripped
        # environment provision saw, never the ambient endpoint.
        # An OBS container on the recorded runtime makes down run
        # the live teardown stub as well as the real gitea
        # teardown (whose runtime calls land in the same log).
        self.set_state("podman", "obs", ["stub-stack-backend"])
        proc = self.run_harness(
            "down", COMPOSE="evil-compose",
            DOCKER_HOST="tcp://192.0.2.1:2375",
            CONTAINER_HOST="ssh://evil.invalid",
            DOCKER_CONTEXT="evil-context",
            CONTAINER_CONNECTION="evil-connection")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        log = self.log_text()
        for line in log.splitlines():
            if line.startswith(("docker ", "podman ", "live-teardown ")):
                self.assertIn(
                    "COMPOSE=UNSET DOCKER_HOST=UNSET "
                    "CONTAINER_HOST=UNSET DOCKER_CONTEXT=UNSET "
                    "CONTAINER_CONNECTION=UNSET", line)
        self.assertNotIn("evil-compose", log)
        self.assertNotIn("192.0.2.1", log)
        self.assertNotIn("evil.invalid", log)
        self.assertNotIn("evil-context", log)
        self.assertNotIn("evil-connection", log)
        self.assertIn("live-teardown ", log)

    def test_port_spelling_collision_and_long_names_refused(self):
        proc = self.run_harness(
            "up", CONSUMER_HARNESS_OBS_PORT="03120",
            CONSUMER_HARNESS_GITEA_PORT="3120")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("ports must differ", proc.stderr)
        for ambient in (
                {"CONSUMER_HARNESS_GITEA_CONTAINER": "a" * 64},
                {"CONSUMER_HARNESS_PROJECT": "a" * 58},
                {"CONSUMER_HARNESS_GITEA_VOLUME": "a" * 129},
                {"CONSUMER_HARNESS_GITEA_TOKEN_FILE": "/tmp/evil-name"}):
            proc = self.run_harness("up", **ambient)
            self.assertNotEqual(proc.returncode, 0, ambient)
        self.assertNotIn("live-provision", self.log_text())

    def test_seed_and_up_refuse_foreign_env_file_without_marker(self):
        with open(self.env_file, "w", encoding="utf-8") as handle:
            handle.write("FOREIGN=1\n")
        for action in ("seed", "up"):
            proc = self.run_harness(action)
            self.assertNotEqual(proc.returncode, 0, action)
            with open(self.env_file, encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "FOREIGN=1\n")
        self.assertNotIn("live-provision", self.log_text())
        self.assertFalse(os.path.exists(self.owner_file))

    def test_down_unreachable_runtime_keeps_env_and_marker(self):
        self.assertEqual(self.run_harness("up").returncode, 0)
        # Docker is installed but unreachable; podman lists no OBS
        # containers. Absence is unproven, so down must not remove
        # the ownership proof.
        proc = self.run_harness("down", STUB_DOCKER_INFO_RC="1")
        self.assertNotEqual(proc.returncode, 0)
        self.assertTrue(os.path.exists(self.env_file))
        self.assertTrue(os.path.exists(self.owner_file))


if __name__ == "__main__":
    unittest.main()
