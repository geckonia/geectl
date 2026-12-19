//! Shared support for the binary integration tests: the isolated
//! binary runner, so the isolation rule — which ambient variables
//! must never leak into the binary under test — lives once, not
//! once per test file.
//!
//! Each test file includes this with `#[path = "common/mod.rs"] mod common;`
//! and imports what it needs.

use std::path::Path;
use std::process::Command;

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
