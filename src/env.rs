//! Environment access: the one place the library reads process
//! environment variables, builds child-process commands, and
//! spawns threads. The binary entry points (`src/main.rs`,
//! `src/bin/`) spawn their entry thread directly and the
//! dispatch (`src/cli_dispatch.rs`) reads argv directly;
//! environment variables everywhere, dispatch included, go
//! through here.
//! Production scratch directories are created under
//! [`temp_dir`] (see [`scratch_dir`]). Clippy's
//! `disallowed_methods`
//! (`clippy.toml`) bans the direct calls in library code — the lint resolves
//! aliases, re-exports, macro expansion, and included files
//! to the same definition — and the scan in
//! `crate::test_scan` catches the plain shapes under
//! `cargo test`, flags an allow covering the lint outside
//! this file, and parses the lint config so it cannot be
//! weakened silently.
//!
//! Production reads are the process environment, unchanged.
//! Under `cfg(test)` a thread may pin overrides (see
//! [`set_override`]): reads on that thread see the pinned values,
//! child commands built through [`command`] carry them in their
//! own environment, and threads spawned through [`spawn_thread`]
//! and friends inherit them. The process environment itself is
//! never mutated, so parallel tests cannot race each other
//! through it — and no `unsafe` is needed, which edition 2024
//! would require for `std::env::set_var` / `remove_var` in a
//! crate that forbids `unsafe_code`.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::Command;

#[cfg(test)]
struct OverrideEntry {
    /// The pinned value: `Some(value)` reads as set, `None` as
    /// unset.
    value: Option<OsString>,
    /// The live guards on this name, innermost last. An entry
    /// inherited from a spawning thread has no guards: the
    /// guards stay on the thread that pinned them.
    guards: Vec<u64>,
}

#[cfg(test)]
thread_local! {
    /// Per-thread environment overrides for tests: a name mapped
    /// to an entry reads as the entry's value, and an unmapped
    /// name falls through to the process environment.
    static OVERRIDES: std::cell::RefCell<
        std::collections::HashMap<String, OverrideEntry>,
    > = std::cell::RefCell::new(std::collections::HashMap::new());

    /// The next guard id on this thread. Ids only have to be
    /// unique within one name's guard stack on one thread.
    static NEXT_GUARD_ID: std::cell::Cell<u64> = const { std::cell::Cell::new(1) };
}

/// The previous override state of one variable, for restoring
/// it when a test guard drops. The token is not `Send`: the
/// override lives on the thread that pinned it, and restoring
/// from another thread would leave the pin behind there and
/// clobber that thread's state for the name.
#[cfg(test)]
pub(crate) struct PreviousOverride {
    /// `None` when the variable had no override, `Some(state)`
    /// when it had one.
    previous: Option<Option<OsString>>,
    id: u64,
    thread: std::thread::ThreadId,
    _not_send: std::marker::PhantomData<*mut ()>,
}

/// Pin one environment variable on this thread, returning its
/// previous override state for [`restore_override`]. `None`
/// pins the variable as unset. Guards on one name restore in
/// LIFO order: [`restore_override`] panics when a guard drops
/// while a later guard on the same name is still live, because
/// restoring out of order would resurrect the outer pin.
#[cfg(test)]
pub(crate) fn set_override(name: &str, value: Option<OsString>) -> PreviousOverride {
    let id = NEXT_GUARD_ID.with(|next| {
        let id = next.get();
        next.set(id + 1);
        id
    });
    let previous = OVERRIDES.with(|overrides| {
        let mut overrides = overrides.borrow_mut();
        match overrides.get_mut(name) {
            Some(entry) => {
                entry.guards.push(id);
                Some(std::mem::replace(&mut entry.value, value))
            }
            None => {
                overrides.insert(
                    name.to_string(),
                    OverrideEntry {
                        value,
                        guards: vec![id],
                    },
                );
                None
            }
        }
    });
    PreviousOverride {
        previous,
        id,
        thread: std::thread::current().id(),
        _not_send: std::marker::PhantomData,
    }
}

/// Restore one variable's override state from
/// [`set_override`]'s return value. Panics when called from a
/// different thread than the one that pinned, or while a later
/// guard on the same name is still live.
#[cfg(test)]
pub(crate) fn restore_override(name: &str, previous: PreviousOverride) {
    assert_eq!(
        previous.thread,
        std::thread::current().id(),
        "environment override for {name} restored on a different thread than it was pinned on"
    );
    OVERRIDES.with(|overrides| {
        let mut overrides = overrides.borrow_mut();
        let entry = overrides
            .get_mut(name)
            .unwrap_or_else(|| panic!("environment override for {name} restored with no live pin"));
        assert_eq!(
            entry.guards.last(),
            Some(&previous.id),
            "environment override for {name} restored out of order: \
             guards on one name drop in LIFO order"
        );
        entry.guards.pop();
        match previous.previous {
            Some(state) => {
                entry.value = state;
            }
            None => {
                overrides.remove(name);
            }
        }
    });
}

/// The pinned state of one variable on this thread: `None`
/// when the name is unpinned, `Some(state)` when it is pinned.
#[cfg(test)]
fn pinned(name: &str) -> Option<Option<OsString>> {
    OVERRIDES.with(|overrides| {
        overrides
            .borrow()
            .get(name)
            .map(|entry| entry.value.clone())
    })
}

/// Read one environment variable, as [`std::env::var_os`].
#[allow(clippy::disallowed_methods)]
pub(crate) fn var_os(name: &str) -> Option<OsString> {
    #[cfg(test)]
    {
        if let Some(pinned) = pinned(name) {
            return pinned;
        }
    }
    std::env::var_os(name)
}

/// Read one environment variable, as [`std::env::var`]: a set
/// variable that is not valid UTF-8 is `NotUnicode`, never
/// silently unset.
pub(crate) fn var(name: &str) -> Result<String, std::env::VarError> {
    match var_os(name) {
        None => Err(std::env::VarError::NotPresent),
        Some(value) => value.into_string().map_err(std::env::VarError::NotUnicode),
    }
}

/// Read one environment variable that must be explicit in
/// tests: production reads the process environment, but under
/// `cfg(test)` only a pinned value answers — an ambient value
/// reads as unset. Persisted-state resolution uses this, so a
/// unit test that does not pin its state path can never read
/// or write the developer's real state directory through an
/// inherited variable; only an explicitly pinned path
/// persists. A non-UTF-8 value reads as unset, matching the
/// `var(..).ok()` shape the callers used before.
pub(crate) fn var_explicit(name: &str) -> Option<String> {
    #[cfg(test)]
    {
        pinned(name)
            .flatten()
            .and_then(|value| value.into_string().ok())
    }
    #[cfg(not(test))]
    {
        var(name).ok()
    }
}

/// The system temporary directory, as [`std::env::temp_dir`]:
/// production is the standard lookup unchanged (`TMPDIR` on
/// Unix, the `TMP`/`TEMP` chain on Windows). Under `cfg(test)`
/// a pinned `TMPDIR` (Unix) wins. On Windows a pin on any
/// name the lookup reads — `TMP`, `TEMP`, `USERPROFILE`,
/// `SystemRoot`, or `WINDIR` — triggers the pinned branch:
/// the `TMP`/`TEMP` chain resolves per name, so pinning `TMP`
/// unset skips it and `TEMP` answers; an empty chain falls
/// back to `USERPROFILE`, then the Windows directory from
/// `SystemRoot` or `WINDIR`, then `C:\Windows`. A test can
/// pin the temporary directory like any other variable.
#[allow(clippy::disallowed_methods)]
pub(crate) fn temp_dir() -> PathBuf {
    #[cfg(all(test, unix))]
    {
        if let Some(pinned) = pinned("TMPDIR") {
            return match pinned {
                Some(dir) if !dir.is_empty() => PathBuf::from(dir),
                _ => PathBuf::from("/tmp"),
            };
        }
    }
    #[cfg(all(test, windows))]
    {
        if windows_temp_dir_triggered(|name| pinned(name).is_some()) {
            // std::env::temp_dir cannot answer here, it
            // would read the ambient values the pins removed.
            return windows_temp_dir_chain(pinned("TMP"), pinned("TEMP"), |name| {
                std::env::var_os(name)
            })
            .unwrap_or_else(|| {
                windows_temp_fallback(
                    var_os("USERPROFILE"),
                    var_os("SystemRoot"),
                    var_os("WINDIR"),
                )
            });
        }
    }
    std::env::temp_dir()
}

/// A scratch directory under [`temp_dir`], so a test pin on
/// the temporary directory decides where it is created.
/// `tempfile::tempdir` resolves the parent inside the
/// dependency from the process environment and would ignore
/// the pin.
pub(crate) fn scratch_dir() -> std::io::Result<tempfile::TempDir> {
    tempfile::tempdir_in(temp_dir())
}

/// [`scratch_dir`] with a name prefix.
pub(crate) fn scratch_dir_with_prefix(prefix: &str) -> std::io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(temp_dir())
}

/// True when a test pin names a variable the Windows
/// temporary-directory lookup reads, so the pinned branch
/// answers instead of `std::env::temp_dir`.
#[cfg(test)]
fn windows_temp_dir_triggered(pinned: impl Fn(&str) -> bool) -> bool {
    ["TMP", "TEMP", "USERPROFILE", "SystemRoot", "WINDIR"]
        .iter()
        .any(|name| pinned(name))
}

/// Resolve the Windows `TMP`/`TEMP` temporary-directory chain
/// under test pins, per name: `tmp` and `temp` are the pinned
/// states (`None` unpinned, `Some(state)` pinned), a pinned
/// value wins, a pinned unset or empty value skips the name,
/// and `ambient` reads an unpinned name from the process
/// environment. `None` when the resolved chain is empty.
#[cfg(test)]
fn windows_temp_dir_chain(
    tmp: Option<Option<OsString>>,
    temp: Option<Option<OsString>>,
    ambient: impl Fn(&str) -> Option<OsString>,
) -> Option<PathBuf> {
    for (name, pinned) in [("TMP", tmp), ("TEMP", temp)] {
        let resolved = match pinned {
            Some(state) => state,
            None => ambient(name),
        };
        if let Some(dir) = resolved.filter(|dir| !dir.is_empty()) {
            return Some(PathBuf::from(dir));
        }
    }
    None
}

/// Fallback after the Windows TMP/TEMP chain:
/// USERPROFILE, then the Windows directory from
/// SystemRoot or WINDIR.
#[cfg(test)]
fn windows_temp_fallback(
    userprofile: Option<OsString>,
    system_root: Option<OsString>,
    windir: Option<OsString>,
) -> PathBuf {
    [userprofile, system_root, windir]
        .into_iter()
        .flatten()
        .find(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// The credential variable bases scrubbed from every child
/// process: the OBS username/password/API key/SSH key, the
/// Gitea token and SSH key, and the SCM token, each with its
/// `_FILE` form and per-instance alias suffix (`GEECTL_GITEA_TOKEN_<ALIAS>`,
/// `GEECTL_GITEA_TOKEN_FILE_<ALIAS>`, and friends — see
/// `crate::auth`). A name matches when it is a base or a base
/// followed by `_` and a suffix, compared case-insensitively:
/// Windows environment names are case-insensitive, so a
/// lower-case spelling is the same variable there.
const CREDENTIAL_VAR_BASES: &[&str] = &[
    "GEECTL_OBS_USERNAME",
    "GEECTL_OBS_PASSWORD",
    "GEECTL_OBS_APIKEY",
    "GEECTL_OBS_SSH_KEY",
    "GEECTL_GITEA_TOKEN",
    "GEECTL_GITEA_SSH_KEY",
    "GEECTL_SCM_TOKEN",
];

/// True when `name` is a geectl credential variable (see
/// [`CREDENTIAL_VAR_BASES`]).
fn is_credential_var(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let upper = name.to_ascii_uppercase();
    CREDENTIAL_VAR_BASES.iter().any(|base| {
        upper == *base
            || upper
                .strip_prefix(base)
                .is_some_and(|suffix| suffix.starts_with('_'))
    })
}

/// Build a child-process command. The geectl credential
/// variables are removed from the child's environment: no
/// child — `git` and the credential helpers and transports it
/// spawns, `ssh`, `podman` and the build scripts it runs,
/// `tar`, a scheduler command — needs them, and a helper or
/// script that inherits them can read secrets it was never
/// handed. A caller that means to hand a variable to its
/// child sets it with `env` after construction; later `env` /
/// `env_remove` calls still win, so a caller's scrub list
/// keeps scrubbing. Under `cfg(test)` the thread's pinned
/// overrides ride in the child's own environment — a pinned
/// `PATH`, `HOME`, or `GIT_*` date must reach the child
/// exactly as a process-environment value would — and a
/// variable pinned as unset is removed from the child's
/// environment; a pinned credential variable is scrubbed like
/// a process-environment one, so a test that needs one in a
/// child sets it explicitly after construction.
#[allow(clippy::disallowed_methods)]
pub(crate) fn command<S: AsRef<OsStr>>(program: S) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(test)]
    OVERRIDES.with(|overrides| {
        for (name, entry) in overrides.borrow().iter() {
            match &entry.value {
                Some(value) => {
                    cmd.env(name, value);
                }
                None => {
                    cmd.env_remove(name);
                }
            }
        }
    });
    for (name, _) in std::env::vars_os() {
        if is_credential_var(&name) {
            cmd.env_remove(&name);
        }
    }
    #[cfg(test)]
    OVERRIDES.with(|overrides| {
        for name in overrides.borrow().keys() {
            if is_credential_var(OsStr::new(name)) {
                cmd.env_remove(name);
            }
        }
    });
    cmd
}

/// Capture this thread's overrides for a spawned thread. The
/// guards stay behind: the spawned thread inherits the values,
/// and restoring them remains the pinning thread's job.
#[cfg(test)]
fn capture_overrides() -> std::collections::HashMap<String, OverrideEntry> {
    OVERRIDES.with(|overrides| {
        overrides
            .borrow()
            .iter()
            .map(|(name, entry)| {
                (
                    name.clone(),
                    OverrideEntry {
                        value: entry.value.clone(),
                        guards: Vec::new(),
                    },
                )
            })
            .collect()
    })
}

/// Install captured overrides on a spawned thread.
#[cfg(test)]
fn install_overrides(overrides: std::collections::HashMap<String, OverrideEntry>) {
    OVERRIDES.with(|slot| *slot.borrow_mut() = overrides);
}

/// Spawn a thread, as [`std::thread::spawn`]. Under `cfg(test)`
/// the new thread inherits this thread's pinned overrides, so
/// work fanned out to worker threads reads the same environment
/// as the test that pinned it.
#[allow(clippy::disallowed_methods)]
pub(crate) fn spawn_thread<F, T>(f: F) -> std::thread::JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    #[cfg(test)]
    {
        let overrides = capture_overrides();
        std::thread::spawn(move || {
            install_overrides(overrides);
            f()
        })
    }
    #[cfg(not(test))]
    {
        std::thread::spawn(f)
    }
}

/// Spawn a scoped thread, as `Scope::spawn`, inheriting pinned
/// overrides under `cfg(test)` like [`spawn_thread`].
#[allow(clippy::disallowed_methods)]
pub(crate) fn spawn_scoped<'scope, 'env, F, T>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    f: F,
) -> std::thread::ScopedJoinHandle<'scope, T>
where
    F: FnOnce() -> T + Send + 'env,
    T: Send + 'env,
{
    #[cfg(test)]
    {
        let overrides = capture_overrides();
        scope.spawn(move || {
            install_overrides(overrides);
            f()
        })
    }
    #[cfg(not(test))]
    {
        scope.spawn(f)
    }
}

/// Spawn a thread from a builder, as `Builder::spawn`,
/// inheriting pinned overrides under `cfg(test)` like
/// [`spawn_thread`].
#[allow(clippy::disallowed_methods)]
pub(crate) fn spawn_with_builder<F, T>(
    builder: std::thread::Builder,
    f: F,
) -> std::io::Result<std::thread::JoinHandle<T>>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    #[cfg(test)]
    {
        let overrides = capture_overrides();
        builder.spawn(move || {
            install_overrides(overrides);
            f()
        })
    }
    #[cfg(not(test))]
    {
        builder.spawn(f)
    }
}

/// Spawn a scoped thread from a builder, as
/// `Builder::spawn_scoped`, inheriting pinned overrides under
/// `cfg(test)` like [`spawn_thread`].
#[allow(clippy::disallowed_methods)]
pub(crate) fn spawn_scoped_with_builder<'scope, 'env, F, T>(
    builder: std::thread::Builder,
    scope: &'scope std::thread::Scope<'scope, 'env>,
    f: F,
) -> std::io::Result<std::thread::ScopedJoinHandle<'scope, T>>
where
    F: FnOnce() -> T + Send + 'env,
    T: Send + 'env,
{
    #[cfg(test)]
    {
        let overrides = capture_overrides();
        builder.spawn_scoped(scope, move || {
            install_overrides(overrides);
            f()
        })
    }
    #[cfg(not(test))]
    {
        builder.spawn_scoped(scope, f)
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn override_pins_set_unset_and_restores_nested() {
        let name = "GEectl_ENV_OVERRIDE_TEST";
        // Unpinned: the process environment answers (unset here).
        assert_eq!(var_os(name), std::env::var_os(name));
        let outer = set_override(name, Some(OsString::from("outer")));
        assert_eq!(var(name).unwrap(), "outer");
        let inner = set_override(name, None);
        assert_eq!(var(name), Err(std::env::VarError::NotPresent));
        restore_override(name, inner);
        assert_eq!(var(name).unwrap(), "outer");
        restore_override(name, outer);
        assert_eq!(var_os(name), std::env::var_os(name));
    }

    #[test]
    fn override_restore_out_of_order_panics() {
        let name = "GEectl_ENV_OVERRIDE_ORDER";
        let outer = set_override(name, Some(OsString::from("outer")));
        let inner = set_override(name, Some(OsString::from("inner")));
        // Restoring the outer guard while the inner is live
        // panics before the pop and consumes the outer token,
        // so keep its parts to restore the outer pin last.
        let outer_parts = (outer.previous, outer.id, outer.thread);
        let restored = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            restore_override(
                name,
                PreviousOverride {
                    previous: outer_parts.0,
                    id: outer_parts.1,
                    thread: outer_parts.2,
                    _not_send: std::marker::PhantomData,
                },
            );
        }));
        assert!(restored.is_err());
        assert_eq!(var(name).unwrap(), "inner");
        restore_override(name, inner);
        assert_eq!(var(name).unwrap(), "outer");
        restore_override(
            name,
            PreviousOverride {
                previous: None,
                id: outer_parts.1,
                thread: outer_parts.2,
                _not_send: std::marker::PhantomData,
            },
        );
        assert_eq!(var_os(name), std::env::var_os(name));
    }

    #[test]
    fn override_restore_on_another_thread_panics() {
        let name = "GEectl_ENV_OVERRIDE_THREAD_AFFINITY";
        let token = set_override(name, Some(OsString::from("pinned")));
        // The token itself is not `Send`, so the parts move and
        // the token is rebuilt on the other thread: the restore
        // must still refuse, and the pin must survive here.
        let id = token.id;
        let parts = (token.previous, token.id, token.thread);
        let handle = std::thread::spawn(move || {
            let rebuilt = PreviousOverride {
                previous: parts.0,
                id: parts.1,
                thread: parts.2,
                _not_send: std::marker::PhantomData,
            };
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                restore_override(name, rebuilt);
            }))
            .is_err()
        });
        assert!(handle.join().unwrap());
        assert_eq!(var(name).unwrap(), "pinned");
        restore_override(
            name,
            PreviousOverride {
                previous: None,
                id,
                thread: std::thread::current().id(),
                _not_send: std::marker::PhantomData,
            },
        );
    }

    #[test]
    fn var_explicit_reads_only_the_pin_in_tests() {
        // Unpinned: the ambient value (PATH is set in the test
        // process) must not answer.
        assert_eq!(var_explicit("PATH"), None);
        let pinned = set_override("PATH", Some(OsString::from("/pinned/bin")));
        assert_eq!(var_explicit("PATH").as_deref(), Some("/pinned/bin"));
        restore_override("PATH", pinned);
        let unset = set_override("PATH", None);
        assert_eq!(var_explicit("PATH"), None);
        restore_override("PATH", unset);
    }

    #[test]
    #[cfg(unix)]
    fn override_non_utf8_reads_as_not_unicode() {
        use std::os::unix::ffi::OsStrExt;
        let name = "GEectl_ENV_OVERRIDE_NON_UTF8";
        let previous = set_override(name, Some(OsStr::from_bytes(b"\xff").to_os_string()));
        assert!(matches!(var(name), Err(std::env::VarError::NotUnicode(_))));
        assert_eq!(
            var_os(name),
            Some(OsStr::from_bytes(b"\xff").to_os_string())
        );
        restore_override(name, previous);
    }

    #[test]
    #[cfg(unix)]
    fn temp_dir_honours_the_tmpdir_pin() {
        let pinned = set_override("TMPDIR", Some(OsString::from("/pinned/tmp")));
        assert_eq!(temp_dir(), PathBuf::from("/pinned/tmp"));
        restore_override("TMPDIR", pinned);
        let unset = set_override("TMPDIR", None);
        assert_eq!(temp_dir(), PathBuf::from("/tmp"));
        restore_override("TMPDIR", unset);
    }

    #[test]
    fn scratch_dir_is_created_under_the_pinned_parent() {
        let parent = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        let pin_name = "TMPDIR";
        #[cfg(windows)]
        let pin_name = "TMP";
        let pinned = set_override(pin_name, Some(parent.path().as_os_str().to_os_string()));
        let scratch = scratch_dir().unwrap();
        assert_eq!(scratch.path().parent(), Some(parent.path()));
        let prefixed = scratch_dir_with_prefix("geectl-scratch-test-").unwrap();
        assert_eq!(prefixed.path().parent(), Some(parent.path()));
        assert!(
            prefixed
                .path()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("geectl-scratch-test-")
        );
        drop(scratch);
        drop(prefixed);
        restore_override(pin_name, pinned);
    }

    #[test]
    fn windows_temp_dir_trigger_covers_every_lookup_name() {
        for name in ["TMP", "TEMP", "USERPROFILE", "SystemRoot", "WINDIR"] {
            assert!(
                windows_temp_dir_triggered(|pinned| pinned == name),
                "pinning {name} alone must trigger the pinned branch"
            );
        }
        assert!(!windows_temp_dir_triggered(|_| false));
    }

    #[test]
    fn windows_temp_dir_chain_resolves_pins_per_name() {
        let ambient = |name: &str| match name {
            "TMP" => Some(OsString::from("C:\\ambient-tmp")),
            "TEMP" => Some(OsString::from("C:\\ambient-temp")),
            _ => None,
        };
        // A pinned value wins over the ambient chain.
        assert_eq!(
            windows_temp_dir_chain(Some(Some(OsString::from("C:\\pinned"))), None, ambient),
            Some(PathBuf::from("C:\\pinned"))
        );
        // Pinning TMP unset skips TMP: the ambient TEMP answers,
        // never the ambient TMP the pin removed.
        assert_eq!(
            windows_temp_dir_chain(Some(None), None, ambient),
            Some(PathBuf::from("C:\\ambient-temp"))
        );
        // Pinning TMP empty reads as unset, the same skip.
        assert_eq!(
            windows_temp_dir_chain(Some(Some(OsString::new())), None, ambient),
            Some(PathBuf::from("C:\\ambient-temp"))
        );
        // Pinning TEMP unset leaves the ambient TMP in place.
        assert_eq!(
            windows_temp_dir_chain(None, Some(None), ambient),
            Some(PathBuf::from("C:\\ambient-tmp"))
        );
        // Both pinned unset: the chain is empty.
        assert_eq!(
            windows_temp_dir_chain(Some(None), Some(None), ambient),
            None
        );
    }

    #[test]
    fn windows_temp_fallback_prefers_userprofile_then_system_root() {
        let some = |v: &str| Some(OsString::from(v));
        assert_eq!(
            windows_temp_fallback(some(r"C:\Users\x"), some(r"D:\Windows"), None),
            PathBuf::from(r"C:\Users\x")
        );
        assert_eq!(
            windows_temp_fallback(None, some(r"D:\Windows"), some(r"E:\Windows")),
            PathBuf::from(r"D:\Windows")
        );
        assert_eq!(
            windows_temp_fallback(Some(OsString::new()), None, some(r"E:\Windows")),
            PathBuf::from(r"E:\Windows")
        );
        assert_eq!(
            windows_temp_fallback(None, None, None),
            PathBuf::from(r"C:\Windows")
        );
    }

    #[test]
    fn command_carries_overrides_into_the_child_environment() {
        let set = set_override("GEectl_ENV_OVERRIDE_CHILD", Some(OsString::from("pinned")));
        let removed = set_override("GEectl_ENV_OVERRIDE_REMOVED", None);
        let cmd = command("git");
        let envs: Vec<(&OsStr, Option<&OsStr>)> = cmd.get_envs().collect();
        assert!(envs.contains(&(
            OsStr::new("GEectl_ENV_OVERRIDE_CHILD"),
            Some(OsStr::new("pinned"))
        )));
        assert!(envs.contains(&(OsStr::new("GEectl_ENV_OVERRIDE_REMOVED"), None)));
        restore_override("GEectl_ENV_OVERRIDE_CHILD", set);
        restore_override("GEectl_ENV_OVERRIDE_REMOVED", removed);
    }

    #[test]
    fn command_scrubs_credential_variables_from_the_child() {
        let pins: Vec<_> = [
            "GEECTL_OBS_USERNAME",
            "GEECTL_OBS_PASSWORD",
            "GEECTL_OBS_PASSWORD_FILE",
            "GEECTL_OBS_PASSWORD_EXAMPLE",
            "GEECTL_OBS_PASSWORD_FILE_EXAMPLE",
            "GEECTL_OBS_APIKEY",
            "GEECTL_OBS_APIKEY_FILE_EXAMPLE",
            "GEECTL_GITEA_TOKEN",
            "GEECTL_GITEA_TOKEN_EXAMPLE",
            "GEECTL_GITEA_TOKEN_FILE_EXAMPLE",
            "GEECTL_SCM_TOKEN",
            "GEECTL_SCM_TOKEN_FILE",
            "GEECTL_GITEA_SSH_KEY",
            "GEECTL_GITEA_SSH_KEY_EXAMPLE",
            "GEECTL_OBS_SSH_KEY",
            "GEECTL_OBS_SSH_KEY_EXAMPLE",
        ]
        .iter()
        .map(|name| (*name, set_override(name, Some(OsString::from("secret")))))
        .collect();
        let url = set_override(
            "GEECTL_OBS_URL",
            Some(OsString::from("https://example.org")),
        );
        let agent = set_override(
            "SSH_AUTH_SOCK",
            Some(OsString::from("/run/user/1000/ssh-agent.sock")),
        );
        let cmd = command("git");
        let envs: Vec<(&OsStr, Option<&OsStr>)> = cmd.get_envs().collect();
        for (name, _) in &pins {
            assert!(
                envs.contains(&(OsStr::new(name), None)),
                "{name} must be removed from the child environment: {envs:?}"
            );
        }
        // A non-credential variable still rides along, and an
        // explicit env call after construction still wins: the
        // scrub is the default, not a ban on a caller that means
        // to hand a variable to its child.
        assert!(envs.contains(&(
            OsStr::new("GEECTL_OBS_URL"),
            Some(OsStr::new("https://example.org"))
        )));
        // The agent socket is not a credential selector: a
        // child that signs with an agent-held key still needs
        // it, so the scrub retains it.
        assert!(envs.contains(&(
            OsStr::new("SSH_AUTH_SOCK"),
            Some(OsStr::new("/run/user/1000/ssh-agent.sock"))
        )));
        let mut explicit = command("git");
        explicit.env("GEECTL_GITEA_TOKEN", "explicit");
        let envs: Vec<(&OsStr, Option<&OsStr>)> = explicit.get_envs().collect();
        assert!(envs.contains(&(
            OsStr::new("GEECTL_GITEA_TOKEN"),
            Some(OsStr::new("explicit"))
        )));
        restore_override("SSH_AUTH_SOCK", agent);
        restore_override("GEECTL_OBS_URL", url);
        for (name, pin) in pins.into_iter().rev() {
            restore_override(name, pin);
        }
    }

    #[test]
    fn spawned_threads_inherit_overrides() {
        let name = "GEectl_ENV_OVERRIDE_THREAD";
        let previous = set_override(name, Some(OsString::from("pinned")));
        let joined = spawn_thread(move || var(name).unwrap()).join().unwrap();
        assert_eq!(joined, "pinned");
        let scoped = std::thread::scope(|scope| {
            spawn_scoped(scope, move || var(name).unwrap())
                .join()
                .unwrap()
        });
        assert_eq!(scoped, "pinned");
        restore_override(name, previous);
        // The pin never reached the process environment.
        assert_eq!(std::env::var_os(name), None);
    }
}
