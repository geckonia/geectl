#!/usr/bin/env python3
"""Seed a local OBS instance with the consumer-harness fixture.

Creates (or reuses, marker-checked) three projects -- consumer-home,
consumer-devel, consumer-target -- each holding consumer-pkg-a/b/c
with a spec and a .changes file (home at 1.1, devel/target at 1.0),
records consumer-devel as the devel project of the target packages,
files one open submit request consumer-home -> consumer-devel
for consumer-pkg-a, and (when Gitea coordinates are given) seeds a
git-backed package consumer-devel/consumer-pkg-git synced from a
marker-checked Gitea repo, waiting for the bridge sync to land.
Mutations go through the geectl CLI (`--live`),
the same path a consumer uses; plain loopback HTTP reads only check
what already exists.

Fail-closed bounds:
- The OBS base must be a bare http:// loopback URL. Anything else
  (https, a real hostname, userinfo, a path) is refused before any
  request is made, so this can never seed a live OBS instance.
- A project or package that already exists without this harness's
  marker title is refused, never overwritten. The Gitea repo and
  its seeded files are marker-checked the same way, and the Gitea
  base must be loopback; the backend-facing scmsync base must be
  loopback or a single-label container name on the local network.
- Credentials are the OBS development defaults seeded by
  tests/live/provision.sh (Admin / opensuse, published in the OBS
  repo's seeds.rb). They are passed to geectl through the
  environment and never printed.

Usage:
  seed.py --obs-url http://127.0.0.1:3120 --geectl target/debug/geectl \
      --gitea-url http://127.0.0.1:3121 \
      --gitea-token-file tests/consumer-harness/.gitea-token.geectl-consumer \
      --scmsync-base http://geectl-consumer-gitea:3000
Prints one JSON object: the seeded names and the request id.
"""

import argparse
import base64
import http.client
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
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
GIT_PROJECT = "consumer-devel"
GIT_PACKAGE = "consumer-pkg-git"
GIT_BRANCH = "main"
GIT_README = f"# {GIT_PACKAGE}\n\n{MARKER}: git-backed seed package.\n"


class SeedError(Exception):
    pass


def _bare_http_parts(raw, name):
    url = raw.strip()
    if url.endswith("/"):
        url = url[:-1]
    if any(c in url for c in "?#@") or any(ord(c) <= 0x20 for c in url):
        raise SeedError(f"{name} must be a bare http:// base URL")
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.path:
        raise SeedError(f"{name} must be a bare http:// base URL")
    try:
        port = parts.port
    except ValueError as err:
        raise SeedError(f"{name} carries an invalid port") from err
    if port is not None and not 1 <= port <= 65535:
        raise SeedError(f"{name} carries an invalid port")
    return url, parts, port


def validate_loopback_base(raw, name="OBS"):
    """Return the cleaned base URL or raise SeedError. Pure."""
    url, parts, port = _bare_http_parts(raw, f"{name} URL")
    if (parts.hostname or "").lower() not in LOOPBACK_HOSTS:
        raise SeedError(
            f"{name} URL host {parts.hostname!r} is not loopback; "
            "the consumer harness only ever seeds a local instance"
        )
    if port is None:
        raise SeedError(f"{name} URL must carry an explicit port")
    return url


# At least one letter/hyphen: a pure-numeric label is an
# integer-IP spelling, never a container name.
CONTAINER_LABEL = re.compile(r"^(?=.*[a-z-])[a-z0-9]([a-z0-9_-]*[a-z0-9])?$")


def validate_scmsync_base(raw):
    """Backend-facing Gitea base: loopback or a container name. Pure.

    The OBS backend fetches over the shared compose network, where
    Gitea is reached by its (single-label) container name. Anything
    that could resolve off that network is refused: dotted hosts,
    integer/hex IP spellings, non-ASCII labels.
    """
    url, parts, port = _bare_http_parts(raw, "scmsync base")
    host = (parts.hostname or "").lower()
    if host in LOOPBACK_HOSTS:
        if port is None:
            raise SeedError("scmsync base on loopback must carry an explicit port")
        return url
    if port is None:
        raise SeedError("scmsync base must carry an explicit port")
    if not CONTAINER_LABEL.match(host) or re.fullmatch(r"0x[0-9a-f]+", host):
        raise SeedError(
            f"scmsync base host {parts.hostname!r} is neither loopback nor a "
            "single-label container name; refusing a base that could leave "
            "the local network")
    return url


def spec_content(package, version):
    return f"Name: {package}\nVersion: {version}\n\n%changelog\n"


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


class Seeder:
    """Seeds through geectl; `fetch` and `run` are injectable for tests.

    fetch(path) -> (status, body_text) for an authenticated GET on the
    loopback instance. run(args) -> parsed JSON dict from a geectl
    invocation (global flags are added by the caller wrapper).
    """

    def __init__(self, fetch, run, scmsync=None):
        self.fetch = fetch
        self.run = run
        # scmsync: dict with clone_url, gitea_user, gitea_fetch(path)
        # -> (status, body), git_seed(workdir) -> (status, head),
        # sync_timeout / sync_interval seconds. None skips the
        # git-backed package (OBS-only seed).
        self.scmsync = scmsync

    def _meta_title(self, path):
        status, body = self.fetch(path)
        if status == 404:
            return None
        if status != 200:
            raise SeedError(f"GET {path} returned {status}; refusing to seed over an unread state")
        # The marker is the fixture <title>, compared exactly after
        # XML parsing: the marker string elsewhere in the document
        # does not make foreign state ours.
        try:
            root = ET.fromstring(body)
        except ET.ParseError as err:
            raise SeedError(
                f"GET {path} returned unparsable XML; refusing to seed") from err
        title = root.text if root.tag == "title" else root.findtext("title")
        return title.strip() if title is not None else ""

    def ensure_project(self, project):
        title = self._meta_title(f"/source/{project}/_meta")
        if title is None:
            self.run([
                "remote", "create-project",
                "--title", MARKER,
                "--description", f"{MARKER}: {project}",
                project,
            ])
            return "created"
        if title != MARKER:
            raise SeedError(
                f"project {project} already exists without the harness marker; "
                "refusing to overwrite foreign state (tear the stack down for a fresh seed)"
            )
        return "reused"

    def ensure_package(self, project, package):
        title = self._meta_title(f"/source/{project}/{package}/_meta")
        if title is None:
            self.run([
                "remote", "create-package",
                "--title", MARKER,
                "--description", f"{MARKER}: {project}/{package}",
                project, package,
            ])
            return "created"
        if title != MARKER:
            raise SeedError(
                f"package {project}/{package} already exists without the harness marker; "
                "refusing to overwrite foreign state"
            )
        return "reused"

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

    def preflight(self):
        """Refuse foreign state before any mutation.

        Every project/package the seed touches, the git package and
        the Gitea repo are marker-checked up front; git content is
        checked in prepare_git before OBS mutations, so a foreign
        refusal leaves OBS untouched.
        """
        for project in PROJECTS:
            title = self._meta_title(f"/source/{project}/_meta")
            if title is not None and title != MARKER:
                raise SeedError(
                    f"project {project} already exists without the "
                    "harness marker; refusing to overwrite foreign state")
            for package in PACKAGES:
                title = self._meta_title(
                    f"/source/{project}/{package}/_meta")
                if title is not None and title != MARKER:
                    raise SeedError(
                        f"package {project}/{package} already exists "
                        "without the harness marker; refusing to "
                        "overwrite foreign state")
        if self.scmsync is not None:
            title = self._meta_title(
                f"/source/{GIT_PROJECT}/{GIT_PACKAGE}/_meta")
            if title is not None and title != MARKER:
                raise SeedError(
                    f"package {GIT_PROJECT}/{GIT_PACKAGE} already "
                    "exists without the harness marker; refusing to "
                    "overwrite foreign state")
            self.check_gitea_repo()

    def check_gitea_repo(self):
        """Return repo status, refusing foreign/unread state. No writes."""
        cfg = self.scmsync
        status, body = cfg["gitea_fetch"]("/api/v1/user")
        if status != 200:
            raise SeedError(
                f"GET /api/v1/user returned {status}; refusing to seed")
        try:
            login = json.loads(body).get("login")
        except (json.JSONDecodeError, AttributeError) as err:
            raise SeedError("GET /api/v1/user returned unreadable JSON") from err
        if login != cfg["gitea_user"]:
            raise SeedError(
                f"Gitea token belongs to {login!r}, not "
                f"{cfg['gitea_user']!r}; refusing to seed")
        path = f"/api/v1/repos/{cfg['gitea_user']}/{GIT_PACKAGE}"
        status, body = cfg["gitea_fetch"](path)
        if status == 404:
            return "absent"
        if status != 200:
            raise SeedError(
                f"GET {path} returned {status}; refusing to seed over "
                "an unread Gitea state")
        try:
            description = json.loads(body).get("description") or ""
        except (json.JSONDecodeError, AttributeError) as err:
            raise SeedError(f"GET {path} returned unreadable JSON") from err
        if MARKER not in description:
            raise SeedError(
                f"Gitea repo {cfg['gitea_user']}/{GIT_PACKAGE} already "
                "exists without the harness marker; refusing to "
                "overwrite foreign state")
        return "reused"

    def ensure_gitea_repo(self):
        if self.check_gitea_repo() == "reused":
            return "reused"
        self.run([
            "gitea", "repo-create", GIT_PACKAGE,
            "--default-branch", GIT_BRANCH,
            "--description", f"{MARKER}: {GIT_PACKAGE}",
        ])
        return "created"

    def ensure_scmsync_package(self):
        clone = f"{self.scmsync['clone_url']}#{GIT_BRANCH}"
        title = self._meta_title(f"/source/{GIT_PROJECT}/{GIT_PACKAGE}/_meta")
        if title is None:
            self.run([
                "remote", "create-package",
                "--title", MARKER,
                "--description", f"{MARKER}: {GIT_PROJECT}/{GIT_PACKAGE}",
                "--scmsync", clone,
                GIT_PROJECT, GIT_PACKAGE,
            ])
            return "created"
        if title != MARKER:
            raise SeedError(
                f"package {GIT_PROJECT}/{GIT_PACKAGE} already exists "
                "without the harness marker; refusing to overwrite "
                "foreign state")
        # Re-assert the wiring on reuse: a marker package whose
        # scmsync URL drifted is repaired, never silently trusted.
        self.run([
            "remote", "set-package-meta", "--scmsync", clone,
            GIT_PROJECT, GIT_PACKAGE,
        ])
        return "reused"

    def wait_for_sync(self, head):
        cfg = self.scmsync
        deadline = time.monotonic() + cfg.get("sync_timeout", 180)
        path = f"/source/{GIT_PROJECT}/{GIT_PACKAGE}/_scmsync.obsinfo"
        while True:
            status, body = self.fetch(path)
            if status == 200:
                for line in body.splitlines():
                    if line.strip() == f"commit: {head}":
                        return
            elif status not in (0, 404) and status < 500:
                raise SeedError(f"GET {path} returned {status}; refusing to seed")
            # 404 (not synced yet), 5xx and transport errors (0) are
            # transient until the deadline.
            if time.monotonic() >= deadline:
                raise SeedError(
                    f"scmsync bridge did not sync {head} into "
                    f"{GIT_PROJECT}/{GIT_PACKAGE} within "
                    f"{cfg.get('sync_timeout', 180)}s")
            time.sleep(cfg.get("sync_interval", 5))

    def prepare_git(self, workdir):
        """Repo + content check/push, before any OBS mutation."""
        repo = self.ensure_gitea_repo()
        git_status, head = self.scmsync["git_seed"](workdir)
        return repo, git_status, head

    def seed_scmsync(self, workdir, prepared):
        repo, git_status, head = prepared
        package = self.ensure_scmsync_package()
        self.wait_for_sync(head)
        return {
            "repo": f"{self.scmsync['gitea_user']}/{GIT_PACKAGE}",
            "repo_status": repo,
            "git_status": git_status,
            "head": head,
            "project": GIT_PROJECT,
            "package": GIT_PACKAGE,
            "package_status": package,
            "clone_url": self.scmsync["clone_url"],
            "branch": GIT_BRANCH,
        }

    def seed(self, workdir):
        self.preflight()
        prepared_git = (self.prepare_git(workdir)
                        if self.scmsync is not None else None)
        result = {"projects": {}, "packages": {}}
        for project in PROJECTS:
            result["projects"][project] = self.ensure_project(project)
        for project in PROJECTS:
            version = VERSIONS[project]
            for package in PACKAGES:
                key = f"{project}/{package}"
                result["packages"][key] = self.ensure_package(project, package)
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
        # One open SR as the filing-flow fixture. Re-seeding files a
        # fresh one; `request file` supersedes the filer's own open
        # request for the same hop, so exactly one stays open.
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
        if self.scmsync is not None:
            result["git"] = self.seed_scmsync(workdir, prepared_git)
        result["request_id"] = str(request_id)
        result["seed_projects"] = list(PROJECTS)
        result["seed_packages"] = list(PACKAGES)
        return result


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # A redirect would forward the Authorization header wherever it
    # points; the local instances never redirect API reads.
    def redirect_request(self, *args, **kwargs):
        return None


# No redirects (Authorization must not follow one) and no proxies
# (loopback reads must never honour http_proxy/https_proxy).
_OPENER = urllib.request.build_opener(
    _NoRedirect, urllib.request.ProxyHandler({}))


def _get(request):
    try:
        with _OPENER.open(request, timeout=30) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        try:
            return err.code, err.read().decode("utf-8", "replace")
        except (OSError, http.client.HTTPException):
            return 0, f"HTTP {err.code} with unreadable body"
    except (urllib.error.URLError, OSError,
            http.client.HTTPException) as err:
        return 0, str(err)


def make_fetch(base, username, password):
    token = base64.b64encode(f"{username}:{password}".encode()).decode()

    def fetch(path):
        return _get(urllib.request.Request(
            base + path, headers={"Authorization": f"Basic {token}"}))

    return fetch


def make_gitea_fetch(base, token):
    def fetch(path):
        return _get(urllib.request.Request(
            base + path, headers={"Authorization": f"token {token}"}))
    return fetch


def git_seed_files():
    return {
        "README.md": GIT_README,
        f"{GIT_PACKAGE}.spec": spec_content(GIT_PACKAGE, "1.0"),
        f"{GIT_PACKAGE}.changes": changes_content(GIT_PACKAGE, GIT_PROJECT),
    }


def make_git_seed(push_url, token_file):
    """Clone the seed repo, ensure the marker files, push if needed.

    Existing content that differs from the fixture is foreign state
    and refuses; identical content is reused with no new commit.
    The token reaches git through an askpass script reading the
    0600 token file, never through argv or the environment value.
    """
    def git(args, cwd=None, env=None):
        proc = subprocess.run(
            ["git", "-c", "credential.helper=", *args], cwd=cwd, env=env,
                              capture_output=True, text=True, timeout=120)
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()

    def seed(workdir):
        askpass = os.path.join(workdir, "git-askpass.sh")
        with open(askpass, "w", encoding="utf-8") as handle:
            handle.write(
                f"#!/bin/sh\ncat {shlex.quote(os.path.abspath(token_file))}\n")
        os.chmod(askpass, 0o700)
        # Hermetic git: no inherited GIT_DIR/config/credential
        # helper or ~/.gitconfig url rewrites may redirect the
        # loopback push or persist the askpass token.
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("GIT_")
               and k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
        env.update({
            "HOME": workdir,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_ASKPASS": askpass,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": "Tomas Chvatal",
            "GIT_AUTHOR_EMAIL": "tomas.chvatal@gmail.com",
            "GIT_COMMITTER_NAME": "Tomas Chvatal",
            "GIT_COMMITTER_EMAIL": "tomas.chvatal@gmail.com",
        })
        clone = tempfile.mkdtemp(prefix="git-seed-", dir=workdir)
        rc, _out, err = git(["clone", push_url, clone], env=env)
        if rc != 0:
            raise SeedError(f"git clone of the seed repo failed: {err[-500:]}")
        # Only two repo shapes are ours: empty (no commits anywhere)
        # or already seeded on the fixture branch. Any other branch
        # or history is foreign state, never adopted or rewritten.
        rc, branches, err = git(
            ["for-each-ref", "--format=%(refname:short)",
             "refs/remotes/origin"], cwd=clone, env=env)
        if rc != 0:
            raise SeedError(f"git for-each-ref failed: {err[-500:]}")
        remote = {b.removeprefix("origin/") for b in branches.splitlines()
                  if b and b not in ("origin", "origin/HEAD")}
        if remote and remote != {GIT_BRANCH}:
            raise SeedError(
                f"seed repo branches {sorted(remote)} are not the "
                f"fixture branch {GIT_BRANCH!r}; refusing foreign state")
        if remote:
            rc, _out, err = git(["checkout", GIT_BRANCH], cwd=clone, env=env)
            if rc != 0:
                raise SeedError(f"git checkout {GIT_BRANCH} failed: {err[-500:]}")
        else:
            rc, _out, err = git(["checkout", "-B", GIT_BRANCH], cwd=clone, env=env)
            if rc != 0:
                raise SeedError(f"git checkout {GIT_BRANCH} failed: {err[-500:]}")
        rc, tags, err = git(["tag", "--list"], cwd=clone, env=env)
        if rc != 0:
            raise SeedError(f"git tag failed: {err[-500:]}")
        if tags:
            raise SeedError(
                f"seed repo carries foreign tags {tags.splitlines()}; "
                "refusing foreign state")
        if remote:
            # Tracked entries must be exactly the fixture files as
            # regular 100644 blobs: symlinks, gitlinks, executables
            # and extra paths are foreign, checked before any
            # fixture file is read or written (a symlinked fixture
            # path must never be followed).
            rc, tree, err = git(
                ["ls-tree", "-r", "-z", "HEAD"], cwd=clone, env=env)
            if rc != 0:
                raise SeedError(f"git ls-tree failed: {err[-500:]}")
            entries = {}
            for entry in tree.split("\0"):
                if not entry:
                    continue
                meta, _, name = entry.partition("\t")
                entries[name] = meta.split(" ")[0]
            if set(entries) - set(git_seed_files()):
                raise SeedError(
                    "seed repo carries foreign files "
                    f"{sorted(set(entries) - set(git_seed_files()))}; "
                    "refusing foreign state")
            bad = {n: m for n, m in entries.items() if m != "100644"}
            if bad:
                raise SeedError(
                    f"seed repo entries {bad} are not regular files; "
                    "refusing foreign state")
        for name, content in git_seed_files().items():
            path = os.path.join(clone, name)
            if os.path.lexists(path):
                try:
                    with open(path, encoding="utf-8") as handle:
                        existing = handle.read()
                except (OSError, UnicodeDecodeError) as err:
                    raise SeedError(
                        f"seed repo file {name} is unreadable: {err}") from err
                if existing != content:
                    raise SeedError(
                        f"seed repo file {name} differs from the "
                        "harness fixture; refusing to overwrite "
                        "foreign state")
            else:
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(content)
        rc, status, err = git(["status", "--porcelain"], cwd=clone, env=env)
        if rc != 0:
            raise SeedError(f"git status failed: {err[-500:]}")
        if not status:
            rc, head, err = git(["rev-parse", "HEAD"], cwd=clone, env=env)
            if rc != 0:
                raise SeedError(f"git rev-parse failed: {err[-500:]}")
            return "reused", head
        rc, _out, err = git(["add", "-A"], cwd=clone, env=env)
        if rc != 0:
            raise SeedError(f"git add failed: {err[-500:]}")
        rc, _out, err = git(
            ["commit", "-m", f"{GIT_PACKAGE}: consumer harness seed"],
            cwd=clone, env=env)
        if rc != 0:
            raise SeedError(f"git commit failed: {err[-500:]}")
        rc, _out, err = git(["push", "origin", GIT_BRANCH], cwd=clone, env=env)
        if rc != 0:
            raise SeedError(f"git push failed: {err[-500:]}")
        rc, head, err = git(["rev-parse", "HEAD"], cwd=clone, env=env)
        if rc != 0:
            raise SeedError(f"git rev-parse failed: {err[-500:]}")
        return "pushed", head

    return seed


def make_run(geectl, base, username, password, home, gitea=None):
    def run(args):
        env = {
            key: value for key, value in os.environ.items()
            if not key.upper().startswith("GEECTL_")
            and key.lower() not in ("http_proxy", "https_proxy", "all_proxy")
        }
        env.update({
            "HOME": home,
            "XDG_CONFIG_HOME": home,
            "XDG_STATE_HOME": home,
            "GEECTL_OBS_URL": base,
            "GEECTL_OBS_USERNAME": username,
            "GEECTL_OBS_PASSWORD": password,
        })
        if gitea is not None:
            env.update({
                "GEECTL_GITEA_URL": gitea[0],
                "GEECTL_GITEA_TOKEN_FILE": gitea[1],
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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--obs-url", required=True)
    parser.add_argument("--geectl", required=True)
    parser.add_argument("--gitea-url",
                        help="loopback Gitea base; with --gitea-token-file "
                             "and --scmsync-base, also seed the "
                             "git-backed package")
    parser.add_argument("--gitea-token-file")
    parser.add_argument("--gitea-user", default="geectl")
    parser.add_argument("--scmsync-base",
                        help="Gitea base the OBS backend fetches from "
                             "(loopback or container name)")
    parser.add_argument("--username", default="Admin")
    parser.add_argument(
        "--password-env", default="CONSUMER_HARNESS_OBS_PASSWORD",
        help="environment variable holding the local instance password "
             "(default: the OBS development default when unset)",
    )
    args = parser.parse_args(argv)
    try:
        base = validate_loopback_base(args.obs_url)
        gitea_args = (args.gitea_url, args.gitea_token_file, args.scmsync_base)
        if any(gitea_args) and not all(gitea_args):
            raise SeedError(
                "--gitea-url, --gitea-token-file and --scmsync-base "
                "must be given together")
        scmsync = None
        gitea_env = None
        if all(gitea_args):
            gitea_base = validate_loopback_base(args.gitea_url, "Gitea")
            scmsync_base = validate_scmsync_base(args.scmsync_base)
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", args.gitea_user):
                raise SeedError(f"invalid Gitea user {args.gitea_user!r}")
            try:
                mode = os.stat(args.gitea_token_file).st_mode
                with open(args.gitea_token_file, encoding="utf-8") as handle:
                    token = handle.read().strip()
            except OSError as err:
                raise SeedError(
                    f"cannot read Gitea token file: {err}") from err
            if mode & 0o077:
                raise SeedError(
                    "Gitea token file must be 0600 (no group/other access)")
            if not token:
                raise SeedError("Gitea token file is empty")
            clone_url = f"{scmsync_base}/{args.gitea_user}/{GIT_PACKAGE}.git"
            parts = urlsplit(gitea_base)
            push_url = (f"{parts.scheme}://{args.gitea_user}@"
                        f"{parts.netloc}/{args.gitea_user}/{GIT_PACKAGE}.git")
            gitea_env = (gitea_base, args.gitea_token_file)
            scmsync = {
                "clone_url": clone_url,
                "gitea_user": args.gitea_user,
                "gitea_fetch": make_gitea_fetch(gitea_base, token),
                "git_seed": make_git_seed(push_url, args.gitea_token_file),
            }
        password = os.environ.get(args.password_env) or "opensuse"
        with tempfile.TemporaryDirectory(prefix="consumer-harness-seed-") as home:
            seeder = Seeder(
                make_fetch(base, args.username, password),
                make_run(args.geectl, base, args.username, password, home,
                         gitea=gitea_env),
                scmsync=scmsync,
            )
            result = seeder.seed(home)
    except SeedError as err:
        print(f"seed refused: {err}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
