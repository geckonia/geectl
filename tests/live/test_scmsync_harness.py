"""Unit tests for the scmsync harness's state-file validation.

The harness itself runs weekly against local instances; these tests
need no instance — they pin the cases where a stale or corrupt state
file must be refused before teardown deletes anything. Run with:
python3 -m unittest discover -s tests/live -p "test_*.py" -v
"""

import importlib.util
import json
import os
import tempfile
import unittest
import unittest.mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_HARNESS = os.path.join(_HERE, "scmsync-harness.py")


def _load_harness():
    spec = importlib.util.spec_from_file_location(
        "scmsync_harness", _HARNESS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


harness = _load_harness()


def _state(**overrides):
    tag = "test1"
    state = {
        "tag": tag,
        "obs_owner": "Admin",
        "gitea_user": harness.GITEA_USER,
        "repo": f"scmsync-harness-{tag}",
        "branch": "main",
        "project": f"home:Admin:scmsync-harness-{tag}",
        "package": f"scmsync-harness-{tag}",
        "clone_url": "http://127.0.0.1:3001/geectl/scmsync-harness-test1.git",
        "rundir": f"{harness.RUNDIR_PREFIX}{tag}",
        "results": {},
        "leftovers": [],
    }
    state.update(overrides)
    return state


class FromStateTest(unittest.TestCase):
    def _load(self, state):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as f:
            json.dump(state, f)
            path = f.name
        try:
            return harness.Harness.from_state(path)
        finally:
            os.unlink(path)

    def test_valid_state_loads(self):
        h = self._load(_state())
        self.assertEqual(h.tag, "test1")
        self.assertEqual(h.repo, "scmsync-harness-test1")
        self.assertEqual(h.project, "home:Admin:scmsync-harness-test1")
        self.assertEqual(h.gitea_user, harness.GITEA_USER)
        self.assertEqual(
            os.path.realpath(h.rundir),
            os.path.realpath("/tmp/scmsync-harness-test1"))

    def test_rundir_dotdot_escape_rejected(self):
        # The exact case from the review: a string-prefix test passes
        # this, and teardown would rm -rf outside the harness prefix.
        with self.assertRaises(RuntimeError):
            self._load(_state(
                rundir="/tmp/scmsync-harness-../../home/user"))

    def test_rundir_dotdot_inside_rejected(self):
        with self.assertRaises(RuntimeError):
            self._load(_state(
                rundir="/tmp/scmsync-harness-test1/../../etc"))

    def test_rundir_symlink_escape_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "target")
            os.makedirs(target)
            link = os.path.join(d, "scmsync-harness-esc")
            os.symlink(target, link)
            with self.assertRaises(RuntimeError):
                self._load(_state(rundir=link))

    def test_rundir_wrong_suffix_rejected(self):
        with self.assertRaises(RuntimeError):
            self._load(_state(rundir="/tmp/scmsync-harness-evil!"))

    def test_rundir_other_tag_rejected(self):
        with self.assertRaises(RuntimeError):
            self._load(_state(rundir="/tmp/scmsync-harness-test2"))

    def test_project_mismatch_rejected(self):
        with self.assertRaises(RuntimeError):
            self._load(_state(
                project="home:victim:scmsync-harness-test1"))

    def test_project_missing_rejected(self):
        state = _state()
        del state["project"]
        with self.assertRaises(RuntimeError):
            self._load(state)

    def test_repo_mismatch_rejected(self):
        with self.assertRaises(RuntimeError):
            self._load(_state(repo="someone-elses-repo"))

    def test_package_mismatch_rejected(self):
        with self.assertRaises(RuntimeError):
            self._load(_state(package="someone-elses-package"))

    def test_gitea_user_mismatch_rejected(self):
        with self.assertRaises(RuntimeError):
            self._load(_state(gitea_user="mallory"))


class LocalUrlTest(unittest.TestCase):
    def test_bare_loopback_bases_accepted_and_cleaned(self):
        for raw, want in (
                ("http://127.0.0.1:3000", "http://127.0.0.1:3000"),
                ("http://127.0.0.2:3000/", "http://127.0.0.2:3000"),
                ("http://localhost:3001", "http://localhost:3001"),
                ("http://[::1]:3000", "http://[::1]:3000")):
            self.assertEqual(
                harness.require_local_url("GEECTL_OBS_URL", raw), want)

    def test_non_bare_or_non_loopback_bases_refused(self):
        for url in (
                "ftp://127.0.0.1:3000",
                "https://127.0.0.1:3000",
                "HTTP://127.0.0.1:3000",
                "http://user:pass@127.0.0.1:3000",
                "http://@127.0.0.1:3000",
                "http://127.0.0.1:3000/path",
                "http://127.0.0.1:3000?x=1",
                "http://127.0.0.1:3000?",
                "http://127.0.0.1:3000#",
                "http://127.0.0.1:99999",
                "http://127.0.0.1:0",
                "http://127.0.0.1",
                "http://api.opensuse.org:3000",
                "http://2130706433:3000",
                ""):
            with self.assertRaises(RuntimeError, msg=url):
                harness.require_local_url("GEECTL_OBS_URL", url)

    def test_scmsync_url_bare_http_container_or_loopback_only(self):
        self.assertEqual(
            harness.require_scmsync_url(
                "http://geectl-gitea-live:3000/"),
            "http://geectl-gitea-live:3000")
        self.assertEqual(
            harness.require_scmsync_url("http://127.0.0.1:3001"),
            "http://127.0.0.1:3001")
        for url in (
                "https://geectl-gitea-live:3000",
                "http://user@geectl-gitea-live:3000",
                "http://@geectl-gitea-live:3000",
                "http://geectl-gitea-live:3000/path",
                "http://geectl-gitea-live:3000?",
                "http://geectl-gitea-live",
                "http://geectl-gitea-live:99999",
                "http://other-host:3000",
                "http://src.opensuse.org:3000"):
            with self.assertRaises(RuntimeError, msg=url):
                harness.require_scmsync_url(url)


class GeectlEnvTest(unittest.TestCase):
    def test_geectl_env_pins_validated_loopback_urls(self):
        # The validated defaults must reach the subprocess: an unset
        # GEECTL_OBS_URL otherwise falls through to geectl's
        # production default, and ambient alias/token/proxy state
        # must not retarget or re-credential the local run.
        polluted = {
            "GEECTL_OBS_USERNAME": "Admin",
            "GEECTL_OBS_PASSWORD": "opensuse",
            "GEECTL_GITEA_TOKEN": "ambient-token",
            "GEECTL_OBS_USERNAME_PROD": "prod-user",
            "GEECTL_FORMAT": "text",
            "http_proxy": "http://127.0.0.1:9",
            "HTTPS_PROXY": "http://127.0.0.1:9",
        }
        with unittest.mock.patch.dict(os.environ, polluted):
            os.environ.pop("GEECTL_OBS_URL", None)
            os.environ.pop("GEECTL_GITEA_URL", None)
            env = harness.geectl_env()
        self.assertEqual(env["GEECTL_OBS_URL"], harness.OBS_URL)
        self.assertEqual(env["GEECTL_GITEA_URL"], harness.GITEA_URL)
        self.assertEqual(
            env["GEECTL_GITEA_TOKEN_FILE"], harness.GITEA_TOKEN_FILE)
        self.assertEqual(env["GEECTL_FORMAT"], "json")
        self.assertEqual(env["GEECTL_OBS_USERNAME"], "Admin")
        self.assertNotIn("GEECTL_GITEA_TOKEN", env)
        self.assertNotIn("GEECTL_OBS_USERNAME_PROD", env)
        self.assertNotIn("http_proxy", env)
        self.assertNotIn("HTTPS_PROXY", env)

    def test_git_env_is_hermetic(self):
        polluted = {
            "GIT_DIR": "/evil/.git",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "url.https://example.invalid/.insteadOf",
            "http_proxy": "http://127.0.0.1:9",
        }
        rig = harness.Harness("envtest", [], keep=False)
        with unittest.mock.patch.dict(os.environ, polluted):
            env = rig.git_env()
        for key in polluted:
            self.assertNotIn(key, env)
        self.assertEqual(env["GIT_ASKPASS"], rig.askpass)
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)


if __name__ == "__main__":
    unittest.main()
