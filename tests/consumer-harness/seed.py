#!/usr/bin/env python3
"""Seed a local OBS instance with the consumer-harness fixture.

Creates (or reuses, marker-checked) three projects -- consumer-home,
consumer-devel, consumer-target -- each holding consumer-pkg-a/b/c
with a spec and a .changes file (home at 1.1, devel/target at 1.0),
records consumer-devel as the devel project of the target packages,
and files one open submit request consumer-home -> consumer-devel
for consumer-pkg-a. Mutations go through the geectl CLI (`--live`),
the same path a consumer uses; plain loopback HTTP reads only check
what already exists.

Fail-closed bounds:
- The OBS base must be a bare http:// loopback URL. Anything else
  (https, a real hostname, userinfo, a path) is refused before any
  request is made, so this can never seed a live OBS instance.
- A project or package that already exists without this harness's
  marker <title> (compared exactly, preflighted for every target
  before the first mutation) is refused, never overwritten.
- Credentials are the OBS development defaults seeded by
  tests/live/provision.sh (Admin / opensuse, published in the OBS
  repo's seeds.rb). They are passed to geectl through the
  environment and never printed.

Usage:
  seed.py --obs-url http://127.0.0.1:3120 --geectl target/debug/geectl
Prints one JSON object: the seeded names and the request id.
"""

import argparse
import base64
import json
import os
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

MARKER = "geectl consumer harness fixture"
PROJECTS = ("consumer-home", "consumer-devel", "consumer-target")
PACKAGES = ("consumer-pkg-a", "consumer-pkg-b", "consumer-pkg-c")
VERSIONS = {"consumer-home": "1.1", "consumer-devel": "1.0", "consumer-target": "1.0"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class SeedError(Exception):
    pass


def validate_loopback_base(raw):
    """Return the cleaned base URL or raise SeedError. Pure."""
    url = raw.strip().rstrip("/").strip()
    parts = urlsplit(url)
    if parts.scheme != "http":
        raise SeedError(f"OBS URL must be http:// on loopback, got scheme {parts.scheme!r}")
    if parts.username or parts.password:
        raise SeedError("OBS URL must not carry userinfo; credentials go through the environment")
    if parts.path or parts.query or parts.fragment:
        raise SeedError("OBS URL must be a bare base URL (no path, query, or fragment)")
    if (parts.hostname or "").lower() not in LOOPBACK_HOSTS:
        raise SeedError(
            f"OBS URL host {parts.hostname!r} is not loopback; "
            "the consumer harness only ever seeds a local instance"
        )
    try:
        port = parts.port
    except ValueError as err:
        raise SeedError(f"OBS URL port is invalid: {err}") from err
    if port is None:
        raise SeedError("OBS URL must carry an explicit port")
    if port == 0:
        raise SeedError("OBS URL port must be in 1-65535, got 0")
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

    def __init__(self, fetch, run):
        self.fetch = fetch
        self.run = run

    def _meta_title(self, path):
        status, body = self.fetch(path)
        if status == 404:
            return None
        if status != 200:
            raise SeedError(f"GET {path} returned {status}; refusing to seed over an unread state")
        # The marker is the fixture <title>, compared exactly after
        # XML parsing: the marker string appearing elsewhere in the
        # document (description, person, ...) does not make foreign
        # state ours. Unparsable or title-less state is foreign.
        try:
            root = ET.fromstring(body)
        except ET.ParseError as err:
            raise SeedError(f"GET {path} returned unparsable XML; refusing to seed") from err
        title = root.text if root.tag == "title" else root.findtext("title")
        return title.strip() if title is not None else None

    def preflight(self):
        """Read every project/package meta before the first mutation.

        Returns {(project, package-or-None): title-or-None}. Any
        existing state whose title is not exactly the marker refuses
        here, so a foreign fixture is never half-overwritten before
        the refusal surfaces.
        """
        state = {}
        targets = [(project, None) for project in PROJECTS]
        targets += [(project, package) for project in PROJECTS for package in PACKAGES]
        for project, package in targets:
            path = f"/source/{project}/_meta" if package is None else f"/source/{project}/{package}/_meta"
            title = self._meta_title(path)
            if title is not None and title != MARKER:
                what = f"project {project}" if package is None else f"package {project}/{package}"
                raise SeedError(
                    f"{what} already exists without the harness marker title; "
                    "refusing to overwrite foreign state (tear the stack down for a fresh seed)"
                )
            state[(project, package)] = title
        return state

    def ensure_project(self, project, title):
        if title is None:
            self.run([
                "remote", "create-project",
                "--title", MARKER,
                "--description", f"{MARKER}: {project}",
                project,
            ])
            return "created"
        return "reused"

    def ensure_package(self, project, package, title):
        if title is None:
            self.run([
                "remote", "create-package",
                "--title", MARKER,
                "--description", f"{MARKER}: {project}/{package}",
                project, package,
            ])
            return "created"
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

    def seed(self, workdir):
        state = self.preflight()
        result = {"projects": {}, "packages": {}}
        for project in PROJECTS:
            result["projects"][project] = self.ensure_project(project, state[(project, None)])
        for project in PROJECTS:
            version = VERSIONS[project]
            for package in PACKAGES:
                key = f"{project}/{package}"
                result["packages"][key] = self.ensure_package(project, package, state[(project, package)])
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
        # request for the same hop, so exactly one of the filer's
        # stays open (another filer's open SR for the hop is theirs
        # and remains).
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
        return result


def make_fetch(base, username, password):
    token = base64.b64encode(f"{username}:{password}".encode()).decode()

    # Loopback reads must never honour http_proxy/https_proxy: the
    # request carries Basic auth, and a proxy could also forge the
    # state checks that gate seed mutations.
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


def make_run(geectl, base, username, password, home):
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
    parser.add_argument("--username", default="Admin")
    parser.add_argument(
        "--password-env", default="CONSUMER_HARNESS_OBS_PASSWORD",
        help="environment variable holding the local instance password "
             "(default: the OBS development default when unset)",
    )
    args = parser.parse_args(argv)
    try:
        base = validate_loopback_base(args.obs_url)
        password = os.environ.get(args.password_env) or "opensuse"
        with tempfile.TemporaryDirectory(prefix="consumer-harness-seed-") as home:
            seeder = Seeder(
                make_fetch(base, args.username, password),
                make_run(args.geectl, base, args.username, password, home),
            )
            result = seeder.seed(home)
    except SeedError as err:
        print(f"seed refused: {err}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
