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
  naming exactly the stack's own Gitea container
  (--gitea-container, a single DNS label) or loopback. Anything
  else is refused before any request is made, so this can never
  seed a live OBS or Gitea instance.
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
  or system/global git config). Marker packages are preflighted
  to file contents too: a drifted spec/.changes or a devel
  linkage naming another project/package refuses pre-write, and
  an exact linkage is left untouched. A build cell that already
  read `succeeded` before a worker-affecting mutation in this
  run never proves the leg: the wait requires a clean (non-dirty)
  cell under a changed results state.
- State-check reads never honour proxy environment variables or
  redirects: the opener carries an empty ProxyHandler and a
  no-redirect handler, so loopback reads (and the credentials on
  them) stay on the machine and a 3xx is unread state, never a
  hop that forwards Authorization to another host. The git seed
  pins http.followRedirects=false for the same reason. Transport
  and subprocess failures are SeedError refusals, not tracebacks.
- Credentials are the OBS development defaults seeded by
  tests/live/provision.sh (Admin / opensuse, published in the OBS
  repo's seeds.rb) and the disposable Gitea token file. They are
  passed through the environment / askpass and never printed.

Usage:
  seed.py --obs-url http://127.0.0.1:3120 --geectl target/debug/geectl \
      [--gitea-url http://127.0.0.1:3121 \
       --gitea-token-file tests/gitea/.gitea-token-geectl-consumer \
       --gitea-container geectl-consumer-gitea \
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
LOOPBACK_HOSTS = {"localhost", "::1"}
# Canonical dotted-quad loopback (127.0.0.0/8, the Rust harness
# bound): each octet decimal without leading zeros, so integer,
# hex, and leading-zero spellings a resolver might reinterpret
# never pass.
LOOPBACK_IPV4_RE = re.compile(
    r"127\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})")


def _is_loopback_host(host):
    if host in LOOPBACK_HOSTS:
        return True
    if not LOOPBACK_IPV4_RE.fullmatch(host):
        return False
    return all(int(part) <= 255 for part in host.split("."))


# At least one letter or hyphen: a pure-numeric label is an
# integer-IP spelling (2130706433 is 127.0.0.1 to a resolver),
# never a container name. A digit-start name such as 9stack-gitea
# stays valid.
# A container bridge hostname is one DNS label: underscores are
# legal in container names but not in hostnames, so a name
# carrying one can never be the scmsync fetch target.
CONTAINER_HOST_RE = re.compile(
    r"(?=.*[A-Za-z-])[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?")
# The fixture login is interpolated into API, push and scmsync
# paths: one path-safe token, never a slash or dot segment.
GITEA_USER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*")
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


def _bare_http_parts(raw, label):
    """Split a bare http:// base or raise SeedError. Pure.

    The raw spelling is judged, not only the parsed parts: an
    empty userinfo/query/fragment (`http://@host`, `...?`, `...#`)
    parses to empty strings, and an uppercase scheme parses to
    lowercase, so `@`, `?`, and `#` anywhere in the base and a
    non-lowercase `http://` prefix refuse outright.
    """
    url = raw.strip().rstrip("/").strip()
    if not url.startswith("http://"):
        raise SeedError(
            f"{label} URL must be http:// on loopback, got {raw!r}")
    if any(char in url for char in "@?#"):
        raise SeedError(
            f"{label} URL must be a bare base URL "
            "(no userinfo, path, query, or fragment)")
    parts = urlsplit(url)
    if parts.path:
        raise SeedError(
            f"{label} URL must be a bare base URL "
            "(no path, query, or fragment)")
    _validated_port(parts, label)
    return url, parts


def validate_loopback_base(raw, label="OBS"):
    """Return the cleaned base URL or raise SeedError. Pure."""
    url, parts = _bare_http_parts(raw, label)
    if not _is_loopback_host((parts.hostname or "").lower()):
        raise SeedError(
            f"{label} URL host {parts.hostname!r} is not loopback; "
            "the consumer harness only ever seeds a local instance"
        )
    return url


def validate_container_name(raw):
    """The stack's Gitea container name: one DNS label. Pure.

    No silent strip/lowercase: the name is judged as given (the
    harness regex refuses the same spellings), at most 63 chars
    (the DNS label bound), case preserved.
    """
    name = raw or ""
    if len(name) > 63 or not CONTAINER_HOST_RE.fullmatch(name) \
            or HEX_IP_HOST_RE.fullmatch(name.lower()):
        raise SeedError(
            f"gitea container name {raw!r} is not a single DNS label; "
            "it is the scmsync bridge hostname, so dotted, underscored, "
            "over-63-char, and numeric/hex IP spellings are refused")
    return name


def validate_gitea_user(raw):
    if not GITEA_USER_RE.fullmatch(raw or ""):
        raise SeedError(
            f"gitea user must match ^[A-Za-z0-9][A-Za-z0-9_-]*$, got {raw!r}")
    return raw


def validate_scmsync_base(raw, container=None):
    """The backend-facing Gitea base: loopback or the stack's container.

    The OBS backend fetches the scmsync repo over the compose
    network, where Gitea answers under its container name. When
    the container is named (harness.sh always names it), the host
    must be exactly that container or loopback: any other single
    label is some other service on the network, not this stack's
    Gitea. Without a container the bound is a single DNS label;
    a dotted name, a public address, and integer/hex IP spellings
    such as 2130706433 or 0x7f000001 (both 127.0.0.1 to a
    resolver) are refused either way, before any request.
    """
    url, parts = _bare_http_parts(raw, "scmsync base")
    host = (parts.hostname or "").lower()
    if container is not None:
        container = validate_container_name(container).lower()
    if _is_loopback_host(host):
        pass
    elif container is not None:
        if host != container:
            raise SeedError(
                f"scmsync base host {parts.hostname!r} is not this stack's "
                f"Gitea container {container!r}; refusing a foreign fetch target")
    elif len(host) > 63 or not CONTAINER_HOST_RE.fullmatch(host) \
            or HEX_IP_HOST_RE.fullmatch(host):
        raise SeedError(
            f"scmsync base host {parts.hostname!r} is neither loopback nor a "
            "single-label container name; refusing a foreign fetch target")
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

    Returns {title, scmsync, devel, repositories}. The title is the parsed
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
    devel_el = root.find("devel")
    devel = None
    if devel_el is not None:
        devel = {"project": devel_el.get("project"),
                 "package": devel_el.get("package")}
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
    return {"title": title, "scmsync": scmsync, "devel": devel,
            "repositories": repositories}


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
                 gitea_container=None,
                 worker_arch=None, prjconf_content=None,
                 sync_timeout=180, build_timeout=1800, poll_interval=5,
                 sleep=time.sleep, clock=time.monotonic):
        self.fetch = fetch
        self.run = run
        self.gitea_fetch = gitea_fetch
        self.gitea_run = gitea_run
        self.git_seed = git_seed
        self.gitea_user = validate_gitea_user(gitea_user)
        self.gitea_container = (
            validate_container_name(gitea_container)
            if gitea_container is not None else None)
        self.scmsync_base = (
            validate_scmsync_base(scmsync_base, self.gitea_container)
            if scmsync_base is not None else None)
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
        plan = {"projects": {}, "packages": {}, "devel": {}}
        project_metas = {}
        package_metas = {}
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
                package_metas[f"{project}/{package}"] = meta
                if meta is None:
                    plan["packages"][f"{project}/{package}"] = "created"
                elif meta["title"] != MARKER:
                    raise SeedError(
                        f"package {project}/{package} already exists without the harness "
                        "marker title; refusing to overwrite foreign state"
                    )
                else:
                    plan["packages"][f"{project}/{package}"] = "reused"
                    self._preflight_files(project, package)
        for package in PACKAGES:
            meta = package_metas[f"consumer-target/{package}"]
            devel = meta["devel"] if meta else None
            expected = {"project": "consumer-devel", "package": package}
            if devel is None:
                plan["devel"][package] = "set"
            elif devel != expected:
                raise SeedError(
                    f"package consumer-target/{package} devel linkage is "
                    f"{devel!r}, not {expected!r}; refusing to rewrite "
                    "foreign state")
            else:
                plan["devel"][package] = "reused"
        if self.git_enabled:
            plan["git"] = self._preflight_git()
        if self.worker_enabled:
            plan["worker"] = self._preflight_worker(project_metas[WORKER_PROJECT])
        return plan

    def _preflight_files(self, project, package):
        # A marker package whose files drifted is not the fixture:
        # refuse pre-write instead of overwriting the drift. A
        # missing file is the one upload case seed() still fills.
        version = VERSIONS[project]
        for filename, content in (
                (f"{package}.spec", spec_content(package, version)),
                (f"{package}.changes", changes_content(package, project))):
            status, body = self.fetch(f"/source/{project}/{package}/{filename}")
            if status == 404:
                continue
            if status != 200:
                raise SeedError(
                    f"GET {project}/{package}/{filename} returned {status}; "
                    "refusing to seed over an unread state")
            if body != content:
                raise SeedError(
                    f"{project}/{package}/{filename} already exists with "
                    "different content; refusing to overwrite drifted "
                    "fixture state (tear the stack down for a fresh seed)")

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
        # Baseline results state before any mutation: a succeeded
        # cell under this same state after a worker-affecting
        # mutation in this run is the pre-mutation cell, not proof.
        # A repository this run creates has no prior cell ("absent").
        baseline_state = "absent"
        if repository_state == "reused":
            baseline_state = self._build_results().get("state")
        return {"repository": repository_state, "prjconf": prjconf_state,
                "arch": self.worker_arch, "name": WORKER_REPOSITORY,
                "baseline_state": baseline_state}

    def _build_results(self):
        return self.run([
            "build", "results", WORKER_PROJECT,
            "--package", WORKER_PACKAGE,
            "--repository", WORKER_REPOSITORY,
            "--arch", self.worker_arch,
        ])

    def ensure_file(self, project, package, filename, content, workdir):
        status, body = self.fetch(f"/source/{project}/{package}/{filename}")
        if status == 200 and body == content:
            return "reused"
        if status == 200:
            raise SeedError(
                f"{project}/{package}/{filename} drifted from the fixture; "
                "refusing to overwrite it")
        if status != 404:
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

    def _wait_for_build(self, baseline_state="absent", mutated=False):
        # Poll the results matrix directly: wait-for-results
        # settles on the broken/unresolvable cell a fresh
        # download-on-demand repository shows while bs_dodup is
        # still fetching metadata, minutes before the first build
        # can dispatch. Broken/unknown/blocked/scheduled/building
        # are pending here; only succeeded proves the leg, a failed
        # package refuses at once, and the deadline bounds the rest.
        # Freshness: when this run mutated worker-affecting state
        # over a reused repository, a clean succeeded cell counts
        # only under a results state different from the preflight
        # baseline (or, when the server reports no state, only
        # after a pending/dirty cell was observed) -- the stale
        # pre-mutation cell must not satisfy the wait. A dirty
        # cell is pending even when its package reads succeeded.
        deadline = self.clock() + self.build_timeout
        last = "no cell yet"
        saw_pending = False
        while True:
            payload = self._build_results()
            for cell in payload.get("results", []):
                if cell.get("repository") != WORKER_REPOSITORY or cell.get("arch") != self.worker_arch:
                    continue
                last = f"cell {cell.get('code')!r} {cell.get('details') or ''}".strip()
                for status in cell.get("statuses", []):
                    if status.get("package") != WORKER_PACKAGE:
                        continue
                    last = f"package {status.get('code')!r}"
                    if status.get("code") == "failed":
                        raise SeedError(
                            f"build of {WORKER_PROJECT}/{WORKER_PACKAGE} in "
                            f"{WORKER_REPOSITORY}/{self.worker_arch} failed; "
                            "the worker leg is not proven")
                    if status.get("code") != "succeeded" or cell.get("dirty"):
                        saw_pending = True
                        continue
                    if mutated and baseline_state not in (None, "absent") \
                            and payload.get("state") == baseline_state:
                        last = "stale succeeded cell (results state unchanged)"
                        continue
                    if mutated and baseline_state is None and not saw_pending:
                        last = "succeeded cell not yet proven fresh"
                        continue
                    return {"project": WORKER_PROJECT, "package": WORKER_PACKAGE,
                            "repository": WORKER_REPOSITORY, "arch": self.worker_arch,
                            "code": "succeeded"}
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
        worker_mutated = False
        if self.worker_enabled:
            worker_mutated = (
                plan["worker"]["repository"] == "created"
                or plan["worker"]["prjconf"] == "created"
                or plan["packages"][f"{WORKER_PROJECT}/{WORKER_PACKAGE}"] == "created")
            self._seed_worker_config(plan, workdir)
            result["worker"] = {
                key: plan["worker"][key]
                for key in ("repository", "prjconf", "arch", "name")}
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
                for filename, content in (
                        (f"{package}.spec", spec_content(package, version)),
                        (f"{package}.changes",
                         changes_content(package, project))):
                    uploaded = self.ensure_file(
                        project, package, filename, content, workdir)
                    if uploaded == "uploaded" and project == WORKER_PROJECT \
                            and package == WORKER_PACKAGE:
                        worker_mutated = True
        for package in PACKAGES:
            if plan["devel"][package] == "reused":
                continue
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
            result["build"] = self._wait_for_build(
                baseline_state=plan["worker"]["baseline_state"],
                mutated=worker_mutated)
        return result


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: a 3xx is unread state, never a hop.

    The default handler re-sends Authorization to the redirect
    target, so a squatted seed port or redirecting endpoint would
    leak the OBS password / Gitea token to an arbitrary host and
    could forge the marker state the seed decisions rest on.
    Returning None turns the 3xx into an HTTPError the fetch
    wrapper converts to a SeedError.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _make_fetch(base, authorization, label):
    # Empty ProxyHandler: loopback state reads must never follow
    # http_proxy into a proxy that would see the credentials or
    # forge the marker state the seed decisions rest on.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect())

    def fetch(path):
        request = urllib.request.Request(
            base + path, headers={"Authorization": authorization})
        try:
            with opener.open(request, timeout=30) as response:
                status = response.status
                body = response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as err:
            status = err.code
            body = err.read().decode("utf-8", "replace")
        except (urllib.error.URLError, OSError) as err:
            raise SeedError(
                f"GET {path} on the local {label} instance failed: {err}; "
                "refusing to seed over an unread state") from err
        if 300 <= status < 400:
            raise SeedError(
                f"GET {path} on the local {label} instance returned "
                f"redirect {status}; refusing to follow it with "
                "credentials attached")
        return status, body

    return fetch


def make_fetch(base, username, password):
    token = base64.b64encode(
        f"{username}:{password}".encode("utf-8")).decode("ascii")
    return _make_fetch(base, f"Basic {token}", "OBS")


def make_gitea_fetch(base, token_file):
    try:
        with open(token_file, encoding="utf-8") as handle:
            token = handle.read().strip()
    except OSError as err:
        raise SeedError(f"cannot read gitea token file {token_file}: {err}") from err
    if not token:
        raise SeedError(f"gitea token file is empty: {token_file}")
    return _make_fetch(base, f"token {token}", "Gitea")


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


def _run_geectl(geectl, env, args):
    try:
        proc = subprocess.run(
            [geectl, "--format", "json", "--live", *args],
            env=env, capture_output=True, text=True, timeout=300,
        )
    except subprocess.TimeoutExpired as err:
        raise SeedError(
            f"geectl {' '.join(args[:2])} timed out after 300s") from err
    except OSError as err:
        raise SeedError(
            f"cannot run geectl {' '.join(args[:2])}: {err}") from err
    if proc.returncode != 0:
        raise SeedError(
            f"geectl {' '.join(args[:2])} failed ({proc.returncode}): "
            f"{proc.stderr.strip()[-500:]}"
        )
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as err:
        raise SeedError(f"geectl {' '.join(args[:2])} returned non-JSON stdout") from err


def make_run(geectl, base, username, password, home):
    def run(args):
        env = _clean_env(home, {
            "GEECTL_OBS_URL": base,
            "GEECTL_OBS_USERNAME": username,
            "GEECTL_OBS_PASSWORD": password,
        })
        return _run_geectl(geectl, env, args)

    return run


def make_gitea_run(geectl, base, token_file, home):
    def run(args):
        env = _clean_env(home, {
            "GEECTL_GITEA_URL": base,
            "GEECTL_GITEA_TOKEN_FILE": token_file,
        })
        return _run_geectl(geectl, env, args)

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
        # http.followRedirects=false: clone/push carry the askpass
        # token, and a redirecting loopback endpoint must not hop
        # it to another host (same bound as the state-read fetch).
        pins = ["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false",
                "-c", "push.gpgsign=false", "-c", "credential.helper=",
                "-c", "http.followRedirects=false"]

        def git(*args, cwd=None, raw=False):
            try:
                proc = subprocess.run(
                    ["git", *pins, *args], cwd=cwd, env=env,
                    capture_output=True, text=True, timeout=300,
                )
            except subprocess.TimeoutExpired as err:
                raise SeedError(
                    f"git {' '.join(args[:1])} timed out after 300s") from err
            except OSError as err:
                raise SeedError(
                    f"cannot run git {' '.join(args[:1])}: {err}") from err
            if proc.returncode != 0:
                raise SeedError(
                    f"git {' '.join(args[:1])} failed ({proc.returncode}): "
                    f"{proc.stderr.strip()[-500:]}")
            return proc.stdout if raw else proc.stdout.strip()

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
            for entry in git("ls-tree", "-r", "-t", "-z", "HEAD",
                             cwd=clone_dir, raw=True).split("\0"):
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
    parser.add_argument("--gitea-container",
                        help="the stack's Gitea container name; the "
                             "scmsync base must name exactly it")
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
        git_args = [args.gitea_url, args.gitea_token_file, args.scmsync_base,
                    args.gitea_container]
        if any(git_args) and not all(git_args):
            raise SeedError(
                "--gitea-url, --gitea-token-file, --gitea-container and "
                "--scmsync-base go together")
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
                    "gitea_user": validate_gitea_user(args.gitea_user),
                    "gitea_container": validate_container_name(
                        args.gitea_container),
                    "scmsync_base": validate_scmsync_base(
                        args.scmsync_base, args.gitea_container),
                })
            if args.worker_arch:
                try:
                    with open(args.prjconf_file, encoding="utf-8") as handle:
                        prjconf = handle.read()
                except OSError as err:
                    raise SeedError(
                        f"cannot read prjconf file {args.prjconf_file}: {err}"
                    ) from err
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
