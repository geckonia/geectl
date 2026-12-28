#!/usr/bin/env python3
"""Unit tests for the consumer harness seed (no containers, no network).

Run: python3 -m unittest discover -s tests/consumer-harness -p "test_*.py" -v
"""

import json
import os
import sys
import tempfile
import unittest
from unittest import mock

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
        for url in (
            "http://src.opensuse.org:3000",
            "https://geectl-consumer-gitea:3000",
            "http://geectl-consumer-gitea",
            "http://geectl-consumer-gitea:3000/path",
            "http://user@geectl-consumer-gitea:3000",
        ):
            with self.assertRaises(seed.SeedError, msg=url):
                seed.validate_scmsync_base(url)


class FetchProxyTest(unittest.TestCase):
    def test_fetch_opener_never_proxies(self):
        # The opener must carry an empty ProxyHandler even when the
        # environment names a proxy: loopback reads carry credentials
        # and decide foreign-state refusals.
        with mock.patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:9"}):
            with mock.patch.object(seed.urllib.request, "build_opener") as build:
                seed.make_fetch("http://127.0.0.1:3120", "Admin", "opensuse")
        handler = build.call_args[0][0]
        self.assertIsInstance(handler, seed.urllib.request.ProxyHandler)
        self.assertEqual(handler.proxies, {})


def meta_xml(title, description="", extra=""):
    return (f"<project name=\"x\"><title>{title}</title>"
            f"<description>{description}</description>{extra}</project>")


class FakeInstance:
    """In-memory OBS state: path -> (status, body), plus a call log."""

    def __init__(self):
        self.state = {}
        self.calls = []
        self.gitea_state = {}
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
            return {"results": [{
                "repository": "standard", "arch": "x86_64",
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


if __name__ == "__main__":
    unittest.main()
