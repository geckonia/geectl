#!/usr/bin/env python3
"""Seed a local OBS instance with the consumer-harness fixture.

Creates (or reuses, marker-checked) three projects -- consumer-home,
consumer-devel, consumer-target -- each holding consumer-pkg-a/b/c
with a buildable spec and a .changes file (home at 1.1, devel/target
at 1.0), records consumer-devel as the devel project of the target
packages, and files one open submit request consumer-home ->
consumer-devel for consumer-pkg-a. Mutations go through the geectl
CLI (`--live`), the same path a consumer uses; plain loopback HTTP
reads only check what already exists.

With --gitea-url/--gitea-token-file/--scmsync-base it also seeds one
git-backed package: the Gitea repository geectl/consumer-pkg-git
(spec + .changes on main, pushed over loopback git) wired into
consumer-devel/consumer-pkg-git as a scmsync package, and waits for
the bridge sync to land the pushed commit on OBS.

With --worker-arch/--prjconf-file it also gives consumer-devel one
repository (`standard`, single arch, download-on-demand against the
Tumbleweed OSS repository) plus the prjconf, and waits for
consumer-pkg-a to build `succeeded` there -- the build-result proof
leg. That leg needs the worker running (harness.sh
CONSUMER_HARNESS_WORKER=1); without a worker the wait times out and
the seed fails, never silently passes.

Fail-closed bounds:
- The OBS and Gitea bases must be bare http:// loopback URLs. The
  scmsync base (the URL the OBS backend fetches) must be http://
  naming the stack's own Gitea container or loopback. Anything else
  is refused before any request is made, so this can never seed a
  live OBS or Gitea instance.
- Every project/package/repository/repo state is preflighted before
  the first mutation: a project or package that already exists
  without this harness's exact marker title (the parsed <title>,
  never a substring), a git package wired to another repo, a
  foreign repository or prjconf, a Gitea token belonging to another
  login, or a foreign Gitea repo is refused before any write, never
  overwritten. The git seed likewise refuses a repo carrying
  foreign branches, tags, extra tracked files, or non-regular
  (symlink/gitlink/executable) entries before writing any fixture
  file, and its git environment is hermetic (no inherited GIT_*
  or system/global git config).
- State-check reads never honour proxy environment variables: the
  opener carries an empty ProxyHandler, so loopback reads (and the
  credentials on them) stay on the machine.
- Credentials are the OBS development defaults seeded by
  tests/live/provision.sh (Admin / opensuse, published in the OBS
  repo's seeds.rb) and the disposable Gitea token file. They are
  passed through the environment / askpass and never printed.

Usage:
  seed.py --obs-url http://127.0.0.1:3120 --geectl target/debug/geectl \
      [--gitea-url http://127.0.0.1:3121 \
       --gitea-token-file tests/gitea/.gitea-token-geectl-consumer \
       --scmsync-base http://geectl-consumer-gitea:3000] \
      [--worker-arch x86_64 --prjconf-file tests/consumer-harness/prjconf]
Prints one JSON object: the seeded names and the request id.
"""

import argparse
import base64
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

MARKER = "geectl consumer harness fixture"
PROJECTS = ("consumer-home", "consumer-devel", "consumer-target")
PACKAGES = ("consumer-pkg-a", "consumer-pkg-b", "consumer-pkg-c")
VERSIONS = {"consumer-home": "1.1", "consumer-devel": "1.0", "consumer-target": "1.0"}
GIT_PACKAGE = "consumer-pkg-git"
GIT_PROJECT = "consumer-devel"
GIT_BRANCH = "main"
WORKER_PROJECT = "consumer-devel"
WORKER_REPOSITORY = "standard"
WORKER_PACKAGE = "consumer-pkg-a"
DOD_URL = "https://download.opensuse.org/tumbleweed/repo/oss/"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
# At least one letter or hyphen: a pure-numeric label is an
# integer-IP spelling (2130706433 is 127.0.0.1 to a resolver),
# never a container name. A digit-start name such as 9stack-gitea
# stays valid.
CONTAINER_HOST_RE = re.compile(r"(?=.*[a-z-])[a-z0-9]([a-z0-9_-]*[a-z0-9])?")
HEX_IP_HOST_RE = re.compile(r"0x[0-9a-f]+")
ARCH_RE = re.compile(r"[A-Za-z0-9_]+")


class SeedError(Exception):
    pass


def _validated_port(parts, label):
    try:
        port = parts.port
    except ValueError as err:
        raise SeedError(f"{label} URL port is not a valid port: {err}") from err
    if port is None:
        raise SeedError(f"{label} URL must carry an explicit port")
    if not 1 <= port <= 65535:
        raise SeedError(f"{label} URL port must be in 1-65535, got {port}")
    return port


def validate_loopback_base(raw, label="OBS"):
    """Return the cleaned base URL or raise SeedError. Pure."""
    url = raw.strip().rstrip("/").strip()
    parts = urlsplit(url)
    if parts.scheme != "http":
        raise SeedError(f"{label} URL must be http:// on loopback, got scheme {parts.scheme!r}")
    if parts.username or parts.password:
        raise SeedError(f"{label} URL must not carry userinfo; credentials go through the environment")
    if parts.path or parts.query or parts.fragment:
        raise SeedError(f"{label} URL must be a bare base URL (no path, query, or fragment)")
    if (parts.hostname or "").lower() not in LOOPBACK_HOSTS:
        raise SeedError(
            f"{label} URL host {parts.hostname!r} is not loopback; "
            "the consumer harness only ever seeds a local instance"
        )
    _validated_port(parts, label)
    return url


def validate_scmsync_base(raw):
    """The backend-facing Gitea base: loopback or the stack's container.

    The OBS backend fetches the scmsync repo over the compose
    network, where Gitea answers under its container name (one
    label, e.g. geectl-consumer-gitea). Any other host -- a dotted
    name, a public address, an integer/hex IP spelling such as
    2130706433 or 0x7f000001 (both 127.0.0.1 to a resolver, and
    neither naming this stack's Gitea) -- is refused before any
    request.
    """
    url = raw.strip().rstrip("/").strip()
    parts = urlsplit(url)
    if parts.scheme != "http":
        raise SeedError(f"scmsync base must be http://, got scheme {parts.scheme!r}")
    if parts.username or parts.password:
        raise SeedError("scmsync base must not carry userinfo")
    if parts.path or parts.query or parts.fragment:
        raise SeedError("scmsync base must be a bare base URL (no path, query, or fragment)")
    host = (parts.hostname or "").lower()
    if host not in LOOPBACK_HOSTS and (
            not CONTAINER_HOST_RE.fullmatch(host)
            or HEX_IP_HOST_RE.fullmatch(host)):
        raise SeedError(
            f"scmsync base host {parts.hostname!r} is neither loopback nor a "
            "single-label container name; refusing a foreign fetch target"
        )
    _validated_port(parts, "scmsync base")
    return url


def validate_arch(raw):
    if not ARCH_RE.fullmatch(raw or ""):
        raise SeedError(f"worker arch must match ^[A-Za-z0-9_]+$, got {raw!r}")
    return raw


def spec_content(package, version):
    # Buildable on purpose: the worker leg builds consumer-devel's
    # packages, and a spec without Summary/License/%files cannot
    # build. noarch keeps the single-arch repository honest -- the
    # package builds on the host arch without arch-specific payload.
    return (
        f"Name:           {package}\n"
        f"Version:        {version}\n"
        "Release:        1\n"
        "Summary:        Consumer harness fixture package\n"
        "License:        MIT\n"
        "BuildArch:      noarch\n"
        "\n"
        "%description\n"
        "Consumer harness fixture package.\n"
        "\n"
        "%prep\n"
        "%build\n"
        "%install\n"
        "mkdir -p %{buildroot}/usr/share/doc/%{name}\n"
        "printf 'consumer harness fixture\\n' > %{buildroot}/usr/share/doc/%{name}/README\n"
        "\n"
        "%files\n"
        "%dir /usr/share/doc/%{name}\n"
        "/usr/share/doc/%{name}/README\n"
        "\n"
        "%changelog\n"
    )


def changes_entry(package, version, date):
    return (
        "-------------------------------------------------------------------\n"
        f"{date} - Tomas Chvatal <tomas.chvatal@gmail.com>\n"
        "\n"
        f"- Update to version {version}.\n"
        f"  * Consumer harness fixture submission for {package}.\n"
    )


def changes_content(package, project):
    # The home file carries the devel/target entry verbatim below its
    # own newer entry: the filing validator refuses a submission
    # whose older entries differ from the target or whose newest
    # entry is not newer than the target's.
    base = changes_entry(package, "1.0", "Thu Nov 19 07:00:00 UTC 2026")
    if project == "consumer-home":
        return changes_entry(package, "1.1", "Fri Nov 20 07:00:00 UTC 2026") + "\n" + base
    return base


def parse_meta(body, what):
    """Parse a project/package _meta document. Pure.

    Returns {title, scmsync, repositories}. The title is the parsed
    <title> text exactly -- a marker string sitting in the
    description of a foreign project must not read as ours.
    Unparsable state refuses: seeding over unread state is how
    foreign fixtures get overwritten.
    """
    try:
        root = ET.fromstring(body)
    except ET.ParseError as err:
        raise SeedError(f"{what} _meta is not parseable XML; refusing to seed over unread state") from err
    title_el = root.find("title")
    title = (title_el.text or "").strip() if title_el is not None else ""
    scmsync_el = root.find("scmsync")
    scmsync = (scmsync_el.text or "").strip() if scmsync_el is not None else None
    repositories = []
    for repo in root.findall("repository"):
        downloads = [
            {"arch": d.get("arch"), "url": d.get("url"), "repotype": d.get("repotype")}
            for d in repo.findall("download")
        ]
        repositories.append({
            "name": repo.get("name"),
            "arch": [(a.text or "").strip() for a in repo.findall("arch")],
            "downloads": downloads,
            "paths": [
                {"project": p.get("project"), "repository": p.get("repository")}
                for p in repo.findall("path")
            ],
        })
    return {"title": title, "scmsync": scmsync, "repositories": repositories}


def expected_repository(arch):
    return {
        "name": WORKER_REPOSITORY,
        "arch": [arch],
        "downloads": [{"arch": arch, "url": DOD_URL, "repotype": "rpmmd"}],
        "paths": [],
    }


class Seeder:
    """Seeds through geectl; the transports are injectable for tests.

    fetch(path) -> (status, body) for an authenticated GET on the
    loopback OBS instance. run(args) -> parsed JSON dict from a
    geectl invocation against OBS. gitea_fetch/gitea_run are the
    same pair against the disposable Gitea. git_seed(files) pushes
    the git fixture and returns the pushed HEAD sha.
    """

    def __init__(self, fetch, run, gitea_fetch=None, gitea_run=None,
                 git_seed=None, gitea_user="geectl", scmsync_base=None,
                 worker_arch=None, prjconf_content=None,
                 sync_timeout=180, build_timeout=1800, poll_interval=5,
                 sleep=time.sleep, clock=time.monotonic):
        self.fetch = fetch
        self.run = run
        self.gitea_fetch = gitea_fetch
        self.gitea_run = gitea_run
        self.git_seed = git_seed
        self.gitea_user = gitea_user
        self.scmsync_base = scmsync_base
        self.worker_arch = worker_arch
        self.prjconf_content = prjconf_content
        self.sync_timeout = sync_timeout
        self.build_timeout = build_timeout
        self.poll_interval = poll_interval
        self.sleep = sleep
        self.clock = clock

    @property
    def git_enabled(self):
        return self.scmsync_base is not None

    @property
    def worker_enabled(self):
        return self.worker_arch is not None

    def scmsync_url(self):
        return f"{self.scmsync_base}/{self.gitea_user}/{GIT_PACKAGE}.git#{GIT_BRANCH}"

    def _meta_state(self, path, what):
        status, body = self.fetch(path)
        if status == 404:
            return None
        if status != 200:
            raise SeedError(f"GET {path} returned {status}; refusing to seed over an unread state")
        return parse_meta(body, what)

    def preflight(self):
        """Classify every fixture object before the first mutation.

        Returns the plan seed() executes: created/reused per project
        and package, the git repo/package state, the worker
        repository/prjconf state. Any foreign or unread state raises
        here, while nothing has been written yet.
        """
        plan = {"projects": {}, "packages": {}}
        project_metas = {}
        for project in PROJECTS:
            meta = self._meta_state(f"/source/{project}/_meta", f"project {project}")
            project_metas[project] = meta
            if meta is None:
                plan["projects"][project] = "created"
            elif meta["title"] != MARKER:
                raise SeedError(
                    f"project {project} already exists without the harness marker title; "
                    "refusing to overwrite foreign state (tear the stack down for a fresh seed)"
                )
            else:
                plan["projects"][project] = "reused"
        for project in PROJECTS:
            for package in PACKAGES:
                meta = self._meta_state(
                    f"/source/{project}/{package}/_meta", f"package {project}/{package}")
                if meta is None:
                    plan["packages"][f"{project}/{package}"] = "created"
                elif meta["title"] != MARKER:
                    raise SeedError(
                        f"package {project}/{package} already exists without the harness "
                        "marker title; refusing to overwrite foreign state"
                    )
                else:
                    plan["packages"][f"{project}/{package}"] = "reused"
        if self.git_enabled:
            plan["git"] = self._preflight_git()
        if self.worker_enabled:
            plan["worker"] = self._preflight_worker(project_metas[WORKER_PROJECT])
        return plan

    def _preflight_git(self):
        meta = self._meta_state(
            f"/source/{GIT_PROJECT}/{GIT_PACKAGE}/_meta",
            f"package {GIT_PROJECT}/{GIT_PACKAGE}")
        if meta is None:
            package_state = "created"
        elif meta["title"] != MARKER:
            raise SeedError(
                f"package {GIT_PROJECT}/{GIT_PACKAGE} already exists without the harness "
                "marker title; refusing to overwrite foreign state"
            )
        elif meta["scmsync"] != self.scmsync_url():
            raise SeedError(
                f"package {GIT_PROJECT}/{GIT_PACKAGE} is wired to "
                f"{meta['scmsync']!r}, not the harness repo {self.scmsync_url()!r}; "
                "refusing to rewire foreign state"
            )
        else:
            package_state = "reused"
        # The token must belong to the fixture user before anything
        # is created or pushed: a token for another login would seed
        # into (or refuse against) the wrong account's namespace.
        status, body = self.gitea_fetch("/api/v1/user")
        if status != 200:
            raise SeedError(
                f"GET /api/v1/user returned {status}; refusing to seed "
                "with an unverified Gitea token")
        try:
            login = json.loads(body).get("login")
        except (json.JSONDecodeError, AttributeError) as err:
            raise SeedError("GET /api/v1/user returned unreadable JSON") from err
        if login != self.gitea_user:
            raise SeedError(
                f"Gitea token belongs to {login!r}, not {self.gitea_user!r}; "
                "refusing to seed")
        status, body = self.gitea_fetch(
            f"/api/v1/repos/{self.gitea_user}/{GIT_PACKAGE}")
        if status == 404:
            repo_state = "created"
        elif status != 200:
            raise SeedError(
                f"GET gitea repo {self.gitea_user}/{GIT_PACKAGE} returned {status}; "
                "refusing to seed over an unread state")
        else:
            try:
                repo = json.loads(body)
            except json.JSONDecodeError as err:
                raise SeedError("gitea repo read returned non-JSON; refusing to seed") from err
            if repo.get("description") != f"{MARKER}: {self.gitea_user}/{GIT_PACKAGE}":
                raise SeedError(
                    f"gitea repo {self.gitea_user}/{GIT_PACKAGE} already exists without "
                    "the harness marker description; refusing to push into foreign state")
            if repo.get("default_branch") not in (None, GIT_BRANCH):
                raise SeedError(
                    f"gitea repo {self.gitea_user}/{GIT_PACKAGE} default branch is "
                    f"{repo.get('default_branch')!r}, not {GIT_BRANCH!r}; refusing")
            repo_state = "reused"
        return {"repo": repo_state, "package": package_state}

    def _preflight_worker(self, project_meta):
        repositories = project_meta["repositories"] if project_meta else []
        expected = expected_repository(self.worker_arch)
        if not repositories:
            repository_state = "created"
        elif repositories == [expected]:
            repository_state = "reused"
        else:
            raise SeedError(
                f"project {WORKER_PROJECT} already carries repositories "
                f"{repositories!r}, not the harness single-arch repository; "
                "refusing to rewrite foreign build configuration")
        status, body = self.fetch(f"/source/{WORKER_PROJECT}/_config")
        if status == 404 or (status == 200 and not body.strip()):
            # A fresh project answers an empty _config: no build
            # configuration yet, not foreign configuration.
            prjconf_state = "created"
        elif status != 200:
            raise SeedError(
                f"GET /source/{WORKER_PROJECT}/_config returned {status}; "
                "refusing to seed over an unread state")
        elif body != self.prjconf_content:
            raise SeedError(
                f"project {WORKER_PROJECT} already carries a different prjconf; "
                "refusing to overwrite foreign build configuration")
        else:
            prjconf_state = "reused"
        return {"repository": repository_state, "prjconf": prjconf_state,
                "arch": self.worker_arch, "name": WORKER_REPOSITORY}

    def ensure_file(self, project, package, filename, content, workdir):
        status, body = self.fetch(f"/source/{project}/{package}/{filename}")
        if status == 200 and body == content:
            return "reused"
        if status not in (200, 404):
            raise SeedError(f"GET {project}/{package}/{filename} returned {status}; refusing to seed")
        path = os.path.join(workdir, filename)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        self.run([
            "remote", "upload-file", "--from", path, project, package, filename,
        ])
        return "uploaded"

    def _seed_worker_config(self, plan, workdir):
        # Repository before the packages upload, so the scheduler
        # sees the final shape once. The whole-meta write starts
        # from the live meta read back through geectl, so persons
        # and flags the fixture does not own survive it.
        if plan["worker"]["repository"] == "created":
            meta = self.run(["remote", "project-meta", WORKER_PROJECT])
            meta["repositories"] = [{
                "name": WORKER_REPOSITORY,
                "arch": [self.worker_arch],
                "downloads": [{
                    "arch": self.worker_arch, "url": DOD_URL, "repotype": "rpmmd",
                }],
            }]
            path = os.path.join(workdir, "consumer-devel-meta.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(meta, handle)
            self.run([
                "remote", "set-project-meta", "--from-file", path, WORKER_PROJECT,
            ])
        if plan["worker"]["prjconf"] == "created":
            path = os.path.join(workdir, "consumer-devel-prjconf")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(self.prjconf_content)
            self.run(["prjconf", "set", "--from-file", path, WORKER_PROJECT])

    def _seed_git(self, plan):
        if plan["git"]["repo"] == "created":
            self.gitea_run([
                "gitea", "repo-create", GIT_PACKAGE,
                "--default-branch", GIT_BRANCH,
                "--description", f"{MARKER}: {self.gitea_user}/{GIT_PACKAGE}",
            ])
        files = {
            f"{GIT_PACKAGE}.spec": spec_content(GIT_PACKAGE, "1.0"),
            f"{GIT_PACKAGE}.changes": changes_content(GIT_PACKAGE, GIT_PROJECT),
        }
        head = self.git_seed(files)
        if plan["git"]["package"] == "created":
            self.run([
                "remote", "create-package",
                "--title", MARKER,
                "--description", f"{MARKER}: {GIT_PROJECT}/{GIT_PACKAGE}",
                "--scmsync", self.scmsync_url(),
                GIT_PROJECT, GIT_PACKAGE,
            ])
        self._wait_for_sync(head)
        return {"repo": f"{self.gitea_user}/{GIT_PACKAGE}",
                "package": f"{GIT_PROJECT}/{GIT_PACKAGE}",
                "branch": GIT_BRANCH, "head": head,
                "scmsync": self.scmsync_url(),
                "repo_state": plan["git"]["repo"],
                "package_state": plan["git"]["package"]}

    def _wait_for_sync(self, head):
        deadline = self.clock() + self.sync_timeout
        while True:
            status, body = self.fetch(
                f"/source/{GIT_PROJECT}/{GIT_PACKAGE}/_scmsync.obsinfo")
            if status == 200:
                for line in body.splitlines():
                    if line.startswith("commit:") and line.split(":", 1)[1].strip() == head:
                        return
            elif status not in (404,):
                raise SeedError(
                    f"GET _scmsync.obsinfo returned {status}; sync state unreadable")
            if self.clock() >= deadline:
                raise SeedError(
                    f"scmsync bridge did not sync {head} into "
                    f"{GIT_PROJECT}/{GIT_PACKAGE} within {self.sync_timeout}s; "
                    "the git-backed fixture is not proven")
            self.sleep(self.poll_interval)

    def _wait_for_build(self):
        # Poll the results matrix directly: wait-for-results
        # settles on the broken/unresolvable cell a fresh
        # download-on-demand repository shows while bs_dodup is
        # still fetching metadata, minutes before the first build
        # can dispatch. Broken/unknown/blocked/scheduled/building
        # are pending here; only succeeded proves the leg, a failed
        # package refuses at once, and the deadline bounds the rest.
        deadline = self.clock() + self.build_timeout
        last = "no cell yet"
        while True:
            payload = self.run([
                "build", "results", WORKER_PROJECT,
                "--package", WORKER_PACKAGE,
                "--repository", WORKER_REPOSITORY,
                "--arch", self.worker_arch,
            ])
            for cell in payload.get("results", []):
                if cell.get("repository") != WORKER_REPOSITORY or cell.get("arch") != self.worker_arch:
                    continue
                last = f"cell {cell.get('code')!r} {cell.get('details') or ''}".strip()
                for status in cell.get("statuses", []):
                    if status.get("package") != WORKER_PACKAGE:
                        continue
                    last = f"package {status.get('code')!r}"
                    if status.get("code") == "succeeded":
                        return {"project": WORKER_PROJECT, "package": WORKER_PACKAGE,
                                "repository": WORKER_REPOSITORY, "arch": self.worker_arch,
                                "code": "succeeded"}
                    if status.get("code") == "failed":
                        raise SeedError(
                            f"build of {WORKER_PROJECT}/{WORKER_PACKAGE} in "
                            f"{WORKER_REPOSITORY}/{self.worker_arch} failed; "
                            "the worker leg is not proven")
            if self.clock() >= deadline:
                raise SeedError(
                    f"build of {WORKER_PROJECT}/{WORKER_PACKAGE} in "
                    f"{WORKER_REPOSITORY}/{self.worker_arch} did not succeed "
                    f"within {self.build_timeout}s (last state: {last}); "
                    "the worker leg is not proven")
            self.sleep(self.poll_interval)

    def seed(self, workdir):
        plan = self.preflight()
        result = {"projects": plan["projects"], "packages": plan["packages"]}
        for project in PROJECTS:
            if plan["projects"][project] == "created":
                self.run([
                    "remote", "create-project",
                    "--title", MARKER,
                    "--description", f"{MARKER}: {project}",
                    project,
                ])
        if self.worker_enabled:
            self._seed_worker_config(plan, workdir)
            result["worker"] = dict(plan["worker"])
        for project in PROJECTS:
            version = VERSIONS[project]
            for package in PACKAGES:
                if plan["packages"][f"{project}/{package}"] == "created":
                    self.run([
                        "remote", "create-package",
                        "--title", MARKER,
                        "--description", f"{MARKER}: {project}/{package}",
                        project, package,
                    ])
                self.ensure_file(project, package, f"{package}.spec",
                                 spec_content(package, version), workdir)
                self.ensure_file(project, package, f"{package}.changes",
                                 changes_content(package, project), workdir)
        for package in PACKAGES:
            self.run([
                "remote", "set-package-meta",
                "--devel-project", "consumer-devel",
                "--devel-package", package,
                "consumer-target", package,
            ])
        if self.git_enabled:
            result["git"] = self._seed_git(plan)
        # One open SR as the filing-flow fixture. Re-seeding files a
        # fresh one; `request file` supersedes the filer's own open
        # request for the same hop, so the filer's stays single.
        filed = self.run([
            "request", "file",
            "--source-project", "consumer-home",
            "--source-package", PACKAGES[0],
            "--target-project", "consumer-devel",
            "--target-package", PACKAGES[0],
            "--without-cleanup",
            "--description", f"Update {PACKAGES[0]} to 1.1: {MARKER} submission",
            "--changes-entry", changes_content(PACKAGES[0], "consumer-home"),
        ])
        request_id = filed.get("id")
        if request_id is None:
            raise SeedError(f"request file returned no id: {filed!r}")
        result["request_id"] = str(request_id)
        result["seed_projects"] = list(PROJECTS)
        result["seed_packages"] = list(PACKAGES)
        if self.worker_enabled:
            result["build"] = self._wait_for_build()
        return result


def make_fetch(base, username, password):
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    # Empty ProxyHandler: loopback state reads must never follow
    # http_proxy into a proxy that would see the credentials or
    # forge the marker state the seed decisions rest on.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def fetch(path):
        request = urllib.request.Request(
            base + path, headers={"Authorization": f"Basic {token}"}
        )
        try:
            with opener.open(request, timeout=30) as response:
                return response.status, response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode("utf-8", "replace")

    return fetch


def make_gitea_fetch(base, token_file):
    with open(token_file, encoding="utf-8") as handle:
        token = handle.read().strip()
    if not token:
        raise SeedError(f"gitea token file is empty: {token_file}")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def fetch(path):
        request = urllib.request.Request(
            base + path, headers={"Authorization": f"token {token}"}
        )
        try:
            with opener.open(request, timeout=30) as response:
                return response.status, response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode("utf-8", "replace")

    return fetch


def _clean_env(home, extra):
    # Hermetic: no inherited GEECTL_* credentials, proxy variables,
    # or GIT_* state (GIT_DIR/GIT_CONFIG_*/credential helpers could
    # redirect a loopback push or persist the askpass token), and
    # no system/global git config (url rewrites in ~/.gitconfig
    # must not move the fixture remote). Callers re-add exactly the
    # variables they mean through `extra`.
    env = {
        key: value for key, value in os.environ.items()
        if not key.upper().startswith(("GEECTL_", "GIT_"))
        and key.lower() not in ("http_proxy", "https_proxy", "all_proxy")
    }
    env.update({"HOME": home, "XDG_CONFIG_HOME": home, "XDG_STATE_HOME": home,
                "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
    env.update(extra)
    return env


def make_run(geectl, base, username, password, home):
    def run(args):
        env = _clean_env(home, {
            "GEECTL_OBS_URL": base,
            "GEECTL_OBS_USERNAME": username,
            "GEECTL_OBS_PASSWORD": password,
        })
        timeout = 300
        proc = subprocess.run(
            [geectl, "--format", "json", "--live", *args],
            env=env, capture_output=True, text=True, timeout=timeout,
        )
        if proc.returncode != 0:
            raise SeedError(
                f"geectl {' '.join(args[:2])} failed ({proc.returncode}): "
                f"{proc.stderr.strip()[-500:]}"
            )
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError as err:
            raise SeedError(f"geectl {' '.join(args[:2])} returned non-JSON stdout") from err

    return run


def make_gitea_run(geectl, base, token_file, home):
    def run(args):
        env = _clean_env(home, {
            "GEECTL_GITEA_URL": base,
            "GEECTL_GITEA_TOKEN_FILE": token_file,
        })
        proc = subprocess.run(
            [geectl, "--format", "json", "--live", *args],
            env=env, capture_output=True, text=True, timeout=300,
        )
        if proc.returncode != 0:
            raise SeedError(
                f"geectl {' '.join(args[:2])} failed ({proc.returncode}): "
                f"{proc.stderr.strip()[-500:]}"
            )
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError as err:
            raise SeedError(f"geectl {' '.join(args[:2])} returned non-JSON stdout") from err

    return run


def make_git_seed(gitea_base, token_file, gitea_user, home, push_url=None):
    """Push the git fixture over loopback; return the HEAD sha.

    The token reaches git through an askpass script in the seed's
    temp home (0700, removed with it), never on a command line or in
    a printed URL. An existing repo is cloned and only recommitted
    when the fixture files differ, so re-seeding is a no-op push.
    Only two repo shapes are ours -- empty, or already seeded on
    the fixture branch with exactly the fixture files as regular
    blobs; foreign branches, tags, extra tracked files, or
    non-regular entries refuse before any fixture file is written
    (a symlinked fixture path must never be followed). push_url is
    a test seam for a local bare repo; production derives it from
    the validated loopback Gitea base.
    """
    def git_seed(files):
        workdir = tempfile.mkdtemp(prefix="consumer-harness-git-", dir=home)
        askpass = os.path.join(workdir, "askpass.sh")
        with open(askpass, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/sh\n")
            handle.write(f"cat {shlex.quote(os.path.abspath(token_file))}\n")
        os.chmod(askpass, 0o700)
        env = _clean_env(home, {
            "GIT_ASKPASS": askpass,
            "GIT_TERMINAL_PROMPT": "0",
        })
        pins = ["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false",
                "-c", "push.gpgsign=false", "-c", "credential.helper="]

        def git(*args, cwd=None):
            proc = subprocess.run(
                ["git", *pins, *args], cwd=cwd, env=env,
                capture_output=True, text=True, timeout=300,
            )
            if proc.returncode != 0:
                raise SeedError(
                    f"git {' '.join(args[:1])} failed ({proc.returncode}): "
                    f"{proc.stderr.strip()[-500:]}")
            return proc.stdout.strip()

        url = push_url
        if url is None:
            parts = urlsplit(gitea_base)
            url = (f"{parts.scheme}://{gitea_user}@{parts.netloc}"
                   f"/{gitea_user}/{GIT_PACKAGE}.git")
        clone_dir = os.path.join(workdir, "repo")
        git("clone", url, clone_dir)
        remote = {
            branch.removeprefix("origin/")
            for branch in git(
                "for-each-ref", "--format=%(refname:short)",
                "refs/remotes/origin", cwd=clone_dir).splitlines()
            if branch and branch not in ("origin", "origin/HEAD")
        }
        if remote and remote != {GIT_BRANCH}:
            raise SeedError(
                f"seed repo branches {sorted(remote)} are not the fixture "
                f"branch {GIT_BRANCH!r}; refusing foreign state")
        if remote:
            git("checkout", GIT_BRANCH, cwd=clone_dir)
        else:
            # An empty repo clones with an unborn HEAD on the host
            # git default branch; pin the fixture branch.
            git("checkout", "-B", GIT_BRANCH, cwd=clone_dir)
        tags = git("tag", "--list", cwd=clone_dir)
        if tags:
            raise SeedError(
                f"seed repo carries foreign tags {tags.splitlines()}; "
                "refusing foreign state")
        if remote:
            entries = {}
            for entry in git("ls-tree", "-r", "-z", "HEAD",
                             cwd=clone_dir).split("\0"):
                if not entry:
                    continue
                meta, _, name = entry.partition("\t")
                entries[name] = meta.split(" ")[0]
            extra = sorted(set(entries) - set(files))
            if extra:
                raise SeedError(
                    f"seed repo carries foreign files {extra}; "
                    "refusing foreign state")
            bad = {name: mode for name, mode in entries.items()
                   if mode != "100644"}
            if bad:
                raise SeedError(
                    f"seed repo entries {bad} are not regular files; "
                    "refusing foreign state")
        git("config", "user.name", "geectl consumer harness", cwd=clone_dir)
        git("config", "user.email", "geectl@test.invalid", cwd=clone_dir)
        for name, content in files.items():
            with open(os.path.join(clone_dir, name), "w", encoding="utf-8") as handle:
                handle.write(content)
        git("add", "-A", cwd=clone_dir)
        status = git("status", "--porcelain", cwd=clone_dir)
        if status:
            git("commit", "-m", f"consumer harness fixture: {GIT_PACKAGE}",
                cwd=clone_dir)
            git("push", "origin", GIT_BRANCH, cwd=clone_dir)
        return git("rev-parse", "HEAD", cwd=clone_dir)

    return git_seed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--obs-url", required=True)
    parser.add_argument("--geectl", required=True)
    parser.add_argument("--username", default="Admin")
    parser.add_argument(
        "--password-env", default="CONSUMER_HARNESS_OBS_PASSWORD",
        help="environment variable holding the local instance password "
             "(default: the OBS development default when unset)",
    )
    parser.add_argument("--gitea-url",
                        help="loopback Gitea base; enables the git-backed seed")
    parser.add_argument("--gitea-token-file",
                        help="0600 token file from tests/gitea/provision.sh")
    parser.add_argument("--gitea-user", default="geectl")
    parser.add_argument("--scmsync-base",
                        help="backend-facing Gitea base (the stack's Gitea "
                             "container name on the compose network)")
    parser.add_argument("--worker-arch",
                        help="single build arch; enables the worker leg")
    parser.add_argument("--prjconf-file",
                        help="prjconf seeded into consumer-devel (worker leg)")
    parser.add_argument("--sync-timeout", type=int, default=180)
    parser.add_argument("--build-timeout", type=int, default=1800)
    args = parser.parse_args(argv)
    try:
        base = validate_loopback_base(args.obs_url)
        password = os.environ.get(args.password_env) or "opensuse"
        git_args = [args.gitea_url, args.gitea_token_file, args.scmsync_base]
        if any(git_args) and not all(git_args):
            raise SeedError(
                "--gitea-url, --gitea-token-file and --scmsync-base go together")
        if bool(args.worker_arch) != bool(args.prjconf_file):
            raise SeedError("--worker-arch and --prjconf-file go together")
        with tempfile.TemporaryDirectory(prefix="consumer-harness-seed-") as home:
            kwargs = {"sync_timeout": args.sync_timeout,
                      "build_timeout": args.build_timeout}
            if all(git_args):
                gitea_base = validate_loopback_base(args.gitea_url, "Gitea")
                kwargs.update({
                    "gitea_fetch": make_gitea_fetch(gitea_base, args.gitea_token_file),
                    "gitea_run": make_gitea_run(
                        args.geectl, gitea_base, args.gitea_token_file, home),
                    "git_seed": make_git_seed(
                        gitea_base, args.gitea_token_file, args.gitea_user, home),
                    "gitea_user": args.gitea_user,
                    "scmsync_base": validate_scmsync_base(args.scmsync_base),
                })
            if args.worker_arch:
                with open(args.prjconf_file, encoding="utf-8") as handle:
                    prjconf = handle.read()
                if not prjconf.strip():
                    raise SeedError(f"prjconf file is empty: {args.prjconf_file}")
                kwargs.update({
                    "worker_arch": validate_arch(args.worker_arch),
                    "prjconf_content": prjconf,
                })
            seeder = Seeder(
                make_fetch(base, args.username, password),
                make_run(args.geectl, base, args.username, password, home),
                **kwargs,
            )
            result = seeder.seed(home)
    except SeedError as err:
        print(f"seed refused: {err}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
