//! Shared support for the binary integration tests: the isolated
//! binary runner, so the isolation rule — which ambient variables
//! must never leak into the binary under test — lives once, not
//! once per test file.
//!
//! Each test file includes this with `#[path = "common/mod.rs"] mod common;`
//! and imports what it needs.

use std::path::Path;
use std::process::Command;

/// A `git` command with a hermetic environment for loopback
/// clone/push in the live tests: no inherited `GIT_*` state
/// (`GIT_DIR`, `GIT_CONFIG_*` url rewrites, credential helpers)
/// or proxy variables can retarget the loopback remote, and no
/// system/global git config is read. Signing, credential
/// helpers, and redirects are pinned off: a redirecting loopback
/// endpoint must not hop a token to another host.
#[allow(dead_code)]
pub fn git_hermetic() -> Command {
    let mut cmd = Command::new("git");
    cmd.args([
        "-c",
        "commit.gpgsign=false",
        "-c",
        "tag.gpgsign=false",
        "-c",
        "push.gpgsign=false",
        "-c",
        "credential.helper=",
        "-c",
        "http.followRedirects=false",
    ]);
    for (name, _) in std::env::vars_os() {
        if name
            .to_str()
            .is_some_and(|name| name.to_ascii_uppercase().starts_with("GIT_"))
        {
            cmd.env_remove(&name);
        }
    }
    for name in [
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
    ] {
        cmd.env_remove(name);
    }
    // Pins go after the removal loops: an ambient variable with
    // one of these names would otherwise env_remove the pin.
    cmd.env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_TERMINAL_PROMPT", "0");
    cmd
}

/// Carry a token to git as an `http.<base>.extraHeader` through
/// the environment, never argv (ps-visible), scoped to the
/// instance base so git only sends it there — the production
/// `token_env` shape.
#[allow(dead_code)]
pub fn git_token_header(cmd: &mut Command, base: &str, header: &str) {
    cmd.env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", format!("http.{base}.extraHeader"))
        .env("GIT_CONFIG_VALUE_0", header);
}

/// The geectl binary with an isolated environment: HOME,
/// XDG_CONFIG_HOME, and XDG_STATE_HOME point at the temp dir
/// (so no real config or persisted auth state is read or
/// written — an inherited absolute XDG_STATE_HOME would
/// otherwise take fixture 401 trips into the developer's
/// actual state directory), and every GEECTL_* variable is
/// removed (so the developer's own environment cannot leak
/// into the test), plus
/// the proxy variables (the live bases are loopback, and a proxy
/// would send them off-host). The removal list is the union of
/// what the test files each removed: the OBS and Gitea credential
/// variables, the alias token variables, `GEECTL_DEBUG`,
/// `GEECTL_DOTENV`, `GEECTL_FORMAT`, and the proxy set. Each file
/// keeps its own temp dir — those never drifted — and the runner
/// takes any path, so the working-copy tests pass a plain `&Path`
/// and the live tests pass their live temp dir's path.
#[allow(dead_code)]
pub fn geectl_isolated(dir: impl AsRef<Path>) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_geectl"));
    let dir = dir.as_ref();
    cmd.env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir)
        .env("XDG_STATE_HOME", dir)
        .env_remove("GEECTL_OBS_URL")
        .env_remove("GEECTL_OBS_USERNAME")
        .env_remove("GEECTL_OBS_PASSWORD")
        .env_remove("GEECTL_OBS_PASSWORD_FILE")
        .env_remove("GEECTL_OBS_APIKEY")
        .env_remove("GEECTL_OBS_APIKEY_FILE")
        .env_remove("GEECTL_OBS_SSH_KEY")
        .env_remove("GEECTL_GITEA_URL")
        .env_remove("GEECTL_GITEA_TOKEN")
        .env_remove("GEECTL_GITEA_TOKEN_FILE")
        .env_remove("GEECTL_GITEA_TOKEN_LIVE")
        .env_remove("GEECTL_GITEA_TOKEN_FILE_LIVE")
        .env_remove("GEECTL_GITEA_SSH_KEY")
        .env_remove("GEECTL_DEBUG")
        .env_remove("GEECTL_DOTENV")
        .env_remove("GEECTL_FORMAT")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy");
    // The explicit list above names the plain variables; the
    // per-instance alias forms (`GEECTL_OBS_SSH_KEY_<ALIAS>`
    // and friends) are unbounded, so every ambient GEECTL_*
    // variable is removed by prefix, as the doc above states.
    // A test that needs one sets it after construction.
    for (name, _) in std::env::vars_os() {
        if name
            .to_str()
            .is_some_and(|name| name.to_ascii_uppercase().starts_with("GEECTL_"))
        {
            cmd.env_remove(&name);
        }
    }
    cmd
}

/// The pinned buildcrab binary the workflow fetched, from
/// `GEECTL_BUILDCRAB_BINARY`: buildcrab is the only engine, so a
/// missing binary fails fast instead of skipping the build. The
/// distro target comes from `GEECTL_BUILDCRAB_DISTRO` (plus the
/// optional release), else the project name's own proof.
#[allow(dead_code)]
pub fn buildcrab_options(project: &str) -> geectl::buildcrab::BuildcrabOptions {
    let binary = std::env::var("GEECTL_BUILDCRAB_BINARY").unwrap_or_else(|_| {
        panic!("GEECTL_BUILDCRAB_BINARY is not set: the workflow must fetch the pinned buildcrab release")
    });
    let (distro, release) = match std::env::var("GEECTL_BUILDCRAB_DISTRO") {
        Ok(distro) if !distro.trim().is_empty() => (
            distro,
            std::env::var("GEECTL_BUILDCRAB_DISTRO_RELEASE")
                .ok()
                .filter(|release| !release.trim().is_empty()),
        ),
        _ => geectl::buildcrab::derive_distro(project).unwrap_or_else(|| {
            panic!(
                "GEECTL_BUILDCRAB_DISTRO is not set and project {project} proves no distro target"
            )
        }),
    };
    geectl::buildcrab::BuildcrabOptions {
        binary: Some(std::path::PathBuf::from(binary)),
        distro,
        distro_release: release,
    }
}
