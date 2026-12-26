//! One-time import of the osc instance mapping from an oscrc file.
//!
//! geectl never reads an oscrc file at runtime: it is another tool's
//! file, with plaintext passwords and possibly a different or stale
//! identity, so trusting it at runtime would let geectl silently act
//! as the wrong identity. The import command (`geectl config
//! import-oscrc`) reads it once, on explicit request, and migrates
//! only the non-secret mapping (alias to apiurl, username) into the
//! config `[instances]` table. The password is never retained: the
//! parser drops `pass` values on sight, and no function here returns
//! one — a section carries only its apiurl and its username.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::auth::{open_file_nonblocking, same_api_url, snapshot_env};
use crate::config::home_dir;
use crate::error::{ErrorKind, GeectlError};

/// The largest oscrc accepted (64 KiB, the same cap as the config and
/// secret files).
pub const MAX_OSCRC_BYTES: usize = 64 * 1024;

/// One apiurl section of an oscrc file: the instance URL and the
/// username for it, when the section carries one. There is no password
/// field by design: the parser drops `pass` values on sight.
///
/// `aliases` is the section's first `aliases` alias, when it names
/// one: osc's host option, a space-separated list (`aliases = foo,
/// bar` in the template spelling) naming the instance. The import
/// uses it as the geectl alias, sanitized like
/// [`crate::config::alias_from_url`], falling back to the apiurl host.
#[derive(Clone, PartialEq, Eq)]
pub struct OscrcSection {
    /// The instance API URL: the section name, or the `apiurl` key of
    /// the `[general]` section.
    pub apiurl: String,
    /// The `user` key of the section, when present and non-empty.
    pub username: Option<String>,
    /// The first alias of the section's `aliases` key, when present
    /// and non-empty.
    pub aliases: Option<String>,
}

impl std::fmt::Debug for OscrcSection {
    /// The apiurl is sanitized: a section name or `apiurl` value
    /// can embed userinfo, and debug output must not echo it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OscrcSection")
            .field("apiurl", &crate::url::sanitize_url_for_error(&self.apiurl))
            .field("username", &self.username)
            .field("aliases", &self.aliases)
            .finish()
    }
}

/// The default oscrc path: `$XDG_CONFIG_HOME/osc/oscrc` when set,
/// else `~/.config/osc/oscrc`.
pub fn default_oscrc_path() -> Result<PathBuf, GeectlError> {
    let env = snapshot_env(&[
        "XDG_CONFIG_HOME",
        "HOME",
        #[cfg(windows)]
        "USERPROFILE",
    ])?;
    resolve_oscrc_path(
        env.get("XDG_CONFIG_HOME").map(String::as_str),
        home_dir(
            env.get("HOME").map(String::as_str),
            env.get("USERPROFILE").map(String::as_str),
        ),
    )
}

/// The legacy oscrc path, `~/.oscrc` — osc's older location, still
/// read by osc. `None` when no home is known. Only an absolute home
/// counts, like [`resolve_oscrc_path`]: a relative HOME would make
/// the lookup CWD-relative.
fn legacy_oscrc_path() -> Result<Option<PathBuf>, GeectlError> {
    let env = snapshot_env(&[
        "HOME",
        #[cfg(windows)]
        "USERPROFILE",
    ])?;
    Ok(home_dir(
        env.get("HOME").map(String::as_str),
        env.get("USERPROFILE").map(String::as_str),
    )
    .filter(|home| Path::new(home).is_absolute())
    .map(|home| PathBuf::from(home).join(".oscrc")))
}

/// Whether the oscrc at `path` can be read: `Ok(true)` when it
/// opens, `Ok(false)` when nothing is there, an error when
/// something is there but unreadable — a permission failure, a
/// broken symlink, or a transient I/O error must never read as
/// "no oscrc file found" or silently fall back to the legacy path.
fn oscrc_readable(path: &Path) -> Result<bool, GeectlError> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: cannot stat oscrc: {e}", path.display()),
        )),
        Ok(_) => match open_file_nonblocking(path) {
            Ok(_) => Ok(true),
            Err(e) => Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!("{}: cannot read oscrc: {e}", path.display()),
            )),
        },
    }
}

/// The oscrc to read when no `--oscrc` is passed: the default path
/// when it reads, else the legacy `~/.oscrc` when that reads. When
/// neither exists the error names both paths and the `--oscrc`
/// option, so the run does not just report the default as missing.
pub fn locate_oscrc_path() -> Result<PathBuf, GeectlError> {
    let default = default_oscrc_path()?;
    if oscrc_readable(&default)? {
        return Ok(default);
    }
    if let Some(legacy) = legacy_oscrc_path()? {
        if oscrc_readable(&legacy)? {
            return Ok(legacy);
        }
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "{}: no oscrc file found (also looked for {}); pass --oscrc to name the file",
                default.display(),
                legacy.display()
            ),
        ));
    }
    Err(GeectlError::new(
        ErrorKind::ConfigError,
        format!(
            "{}: no oscrc file found; pass --oscrc to name the file",
            default.display()
        ),
    ))
}

/// Pure path resolution, for tests: the XDG path wins when set and
/// absolute, else the home default — also only when absolute, like
/// the config path resolution: a relative HOME would make the
/// lookup CWD-relative.
pub fn resolve_oscrc_path(
    xdg_config_home: Option<&str>,
    home: Option<&str>,
) -> Result<PathBuf, GeectlError> {
    if let Some(xdg) = xdg_config_home.filter(|p| Path::new(p).is_absolute()) {
        return Ok(PathBuf::from(xdg).join("osc").join("oscrc"));
    }
    if let Some(home) = home.filter(|p| Path::new(p).is_absolute()) {
        return Ok(PathBuf::from(home)
            .join(".config")
            .join("osc")
            .join("oscrc"));
    }
    Err(GeectlError::new(
        ErrorKind::ConfigError,
        "cannot locate an oscrc file: set XDG_CONFIG_HOME or HOME, or pass --oscrc",
    ))
}

/// Read an oscrc file: a missing file is an error (unlike the geectl
/// config — the user asked to import from this file), a FIFO or device
/// is refused before any byte is read, a file readable by group or
/// other is refused on Unix (it carries plaintext passwords — the
/// same mode rule as a secret file, even though the import drops
/// them), the read is capped, and the content must be UTF-8. The
/// content is returned as text; the caller
/// parses it with [`parse_oscrc`], which drops password values.
pub(crate) fn read_oscrc(path: &Path) -> Result<String, GeectlError> {
    let file = match open_file_nonblocking(path) {
        Ok(file) => file,
        Err(e) => {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!("{}: cannot read oscrc: {e}", path.display()),
            ));
        }
    };
    match file.metadata() {
        Ok(meta) if meta.is_file() => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let mode = meta.mode();
                if mode & 0o077 != 0 {
                    return Err(GeectlError::new(
                        ErrorKind::ConfigError,
                        format!(
                            "{}: readable by group or other (mode {:o}); run `chmod 600 {}`",
                            path.display(),
                            mode & 0o777,
                            path.display()
                        ),
                    ));
                }
            }
        }
        Ok(_) => {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!("{}: not a regular file", path.display()),
            ));
        }
        Err(e) => {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!("{}: cannot read oscrc: {e}", path.display()),
            ));
        }
    }
    let mut bytes = Vec::new();
    if let Err(e) = file
        .take((MAX_OSCRC_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
    {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: cannot read oscrc: {e}", path.display()),
        ));
    }
    if bytes.len() > MAX_OSCRC_BYTES {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: oscrc exceeds {MAX_OSCRC_BYTES} bytes", path.display()),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: oscrc is not valid UTF-8", path.display()),
        )
    })
}

/// Read and parse an oscrc file in one step: the sections the
/// import migrates, with `pass` values dropped by the parser and
/// never returned. This is the public read surface; the raw text
/// (which carries plaintext passwords) stays crate-internal.
pub fn read_oscrc_sections(path: &Path) -> Result<Vec<OscrcSection>, GeectlError> {
    parse_oscrc(&read_oscrc(path)?, path)
}

/// Parse oscrc text (INI: `[section]` headers, `key = value` lines,
/// `#`/`;` comments, indented or not, and indented continuation
/// lines). Returns the instance sections in first-seen order,
/// merged by apiurl: the `[general]` section contributes its
/// `apiurl` key, any other
/// section named by an `http(s)` URL contributes itself, and any
/// other section is ignored (it names no instance). A section's
/// username is its `user` key, when present and non-empty; the
/// `pass` value is dropped on sight and never retained. A section's
/// alias is the first token of its `aliases` key (a host option —
/// a `[general]` entry is ignored); without one the import derives
/// the alias from the apiurl host.
///
/// A malformed line, a key before the first section, a duplicate
/// section, a duplicate retained key (`user`/`apiurl`/`aliases`)
/// in one section, or conflicting values for one apiurl across
/// sections fails closed — never naming line content, which
/// could hold a password.
pub fn parse_oscrc(text: &str, path: &Path) -> Result<Vec<OscrcSection>, GeectlError> {
    let mut sections: Vec<(String, Vec<(String, String)>)> = Vec::new();
    let mut current: Option<usize> = None;
    // The key a continuation line extends, as an index into the
    // current section's keys; cleared by a blank line or a new
    // section, so a continuation can never land in the wrong section.
    let mut pending_key: Option<usize> = None;
    // A dropped key's continuation lines are skipped, never
    // retained: `pass` and every other key the import does not
    // read are dropped on sight, continuations included.
    let mut pending_dropped = false;
    for (index, raw_line) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw_line.trim_end();
        if line.starts_with([' ', '\t']) {
            // As in configparser: a comment, not continuation text, and the value goes on.
            if line.trim_start().starts_with(['#', ';']) {
                continue;
            }
            if pending_dropped {
                continue;
            }
            match (current, pending_key) {
                (Some(section), Some(key)) if key < sections[section].1.len() => {
                    sections[section].1[key].1.push('\n');
                    sections[section].1[key].1.push_str(line.trim());
                    continue;
                }
                _ => return Err(malformed(path, line_no)),
            }
        }
        let line = strip_inline_comment(line).trim_start();
        if line.is_empty() {
            pending_key = None;
            pending_dropped = false;
            continue;
        }
        if line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('[') {
            let Some(rest) = line.strip_prefix('[') else {
                return Err(malformed(path, line_no));
            };
            let Some((name, after)) = rest.split_once(']') else {
                return Err(malformed(path, line_no));
            };
            let after = strip_inline_comment(after).trim();
            if !after.is_empty() {
                return Err(malformed(path, line_no));
            }
            let name = name.trim().to_string();
            if name.is_empty() {
                return Err(malformed(path, line_no));
            }
            if sections.iter().any(|(n, _)| n == &name) {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{}: duplicate oscrc section at line {line_no}",
                        path.display()
                    ),
                ));
            }
            sections.push((name, Vec::new()));
            current = Some(sections.len() - 1);
            pending_key = None;
            pending_dropped = false;
            continue;
        }
        let Some(section) = current else {
            return Err(malformed(path, line_no));
        };
        // The delimiter is the first `=` or `:` in the line, as in
        // configparser. The value keeps its own `:` (the URL scheme)
        // because the split happens at the first delimiter only.
        let Some(split) = line
            .find(['=', ':'])
            .map(|i| (line[..i].trim().to_ascii_lowercase(), line[i + 1..].trim()))
        else {
            return Err(malformed(path, line_no));
        };
        let (key, value) = split;
        if key.is_empty() {
            return Err(malformed(path, line_no));
        }
        if matches!(key.as_str(), "user" | "apiurl" | "aliases") {
            // A duplicate key in one section fails closed, like a
            // duplicate section: first-wins would silently pick one
            // of two usernames/apiurls.
            if sections[section].1.iter().any(|(k, _)| k == &key) {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!("{}: duplicate oscrc key at line {line_no}", path.display()),
                ));
            }
            sections[section].1.push((key, value.to_string()));
            pending_key = Some(sections[section].1.len() - 1);
            pending_dropped = false;
        } else {
            pending_key = None;
            pending_dropped = true;
        }
    }
    let mut merged: Vec<OscrcSection> = Vec::new();
    for (name, keys) in sections {
        let username = keys
            .iter()
            .find(|(key, _)| key == "user")
            .map(|(_, value)| value.trim().to_string())
            .filter(|value| !value.is_empty());
        if name.eq_ignore_ascii_case("general") {
            if let Some(apiurl) = keys
                .iter()
                .find(|(key, _)| key == "apiurl")
                .map(|(_, value)| value.trim().to_string())
                .filter(|value| !value.is_empty())
            {
                // `aliases` is a host option: a `[general]` entry
                // names no instance, so it is ignored here.
                merge_section(&mut merged, apiurl, username, None, path)?;
            }
            continue;
        }
        if name.starts_with("http://") || name.starts_with("https://") {
            let aliases = keys
                .iter()
                .find(|(key, _)| key == "aliases")
                .and_then(|(_, value)| first_alias(value));
            merge_section(&mut merged, name, username, aliases, path)?;
        }
        // Any other section names no instance; ignored.
    }
    Ok(merged)
}

/// The first alias of an oscrc `aliases` value: osc spells the list
/// space-separated, the shipped template comma-separated, so both
/// separators split — the first token wins, and an empty or
/// separator-only value names none. The token is sanitized like
/// [`crate::config::alias_from_url`], so a raw `my-obs` becomes
/// the valid geectl alias `my_obs`; a token that sanitizes to
/// nothing names none, and the alias is derived from the apiurl.
fn first_alias(value: &str) -> Option<String> {
    value
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .find(|token| !token.is_empty())
        .map(crate::config::sanitize_alias)
        .filter(|alias| !alias.is_empty())
}

/// Strip an inline comment: a `#` or `;` at the start, or preceded by
/// whitespace, starts one — a `#` glued to a value (as in a password)
/// does not. The value is never inspected by the caller beyond this
/// cut, so a password containing `#` survives the cut untouched and
/// is then dropped with the rest of the `pass` line.
fn strip_inline_comment(line: &str) -> &str {
    let mut previous = ' ';
    for (index, ch) in line.char_indices() {
        if (ch == '#' || ch == ';') && (index == 0 || previous.is_whitespace()) {
            return &line[..index];
        }
        previous = ch;
    }
    line
}

/// Merge one parsed section into the result by apiurl: a second
/// section for the same URL fills in a missing username or alias;
/// a conflicting username or alias for the same URL refuses, like
/// a duplicate key — first-wins would silently pick one identity.
fn merge_section(
    merged: &mut Vec<OscrcSection>,
    apiurl: String,
    username: Option<String>,
    aliases: Option<String>,
    path: &Path,
) -> Result<(), GeectlError> {
    // A credentialed apiurl refuses: a section name or apiurl
    // value can embed userinfo, and the public section surface
    // returns no password. The error names no credential.
    if crate::url::url_has_credentials(&apiurl) {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("{}: oscrc apiurl must not contain userinfo", path.display()),
        ));
    }
    // Spelling variants of one instance (host case, default
    // port, trailing slash) merge under the same identity the
    // resolvers use, so a conflict cannot hide behind spelling.
    if let Some(existing) = merged
        .iter_mut()
        .find(|s| s.apiurl == apiurl || same_api_url(&s.apiurl, &apiurl).unwrap_or(false))
    {
        for (slot, value) in [
            (&mut existing.username, username),
            (&mut existing.aliases, aliases),
        ] {
            match (&*slot, value) {
                (None, value) => *slot = value,
                (Some(current), Some(value)) if *current != value => {
                    return Err(GeectlError::new(
                        ErrorKind::ConfigError,
                        format!(
                            "{}: conflicting oscrc values for one apiurl",
                            path.display()
                        ),
                    ));
                }
                _ => {}
            }
        }
        return Ok(());
    }
    merged.push(OscrcSection {
        apiurl,
        username,
        aliases,
    });
    Ok(())
}

/// A malformed oscrc line: the path and line number only, never the
/// line content — it could hold a password.
fn malformed(path: &Path, line: usize) -> GeectlError {
    GeectlError::new(
        ErrorKind::ConfigError,
        format!("{}: malformed oscrc at line {line}", path.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oscrc_path() -> PathBuf {
        PathBuf::from("/x/osc/oscrc")
    }

    const TWO_SECTIONS: &str = "\
[general]
apiurl = https://api.opensuse.org

[https://api.opensuse.org]
user = fakeuser@example.com
pass = fake-password-7XQ2

[https://obs.example.com]
user = otheruser
pass = fake-password-9ZQ4
";

    #[test]
    #[cfg(unix)]
    fn read_oscrc_refuses_a_group_or_other_readable_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oscrc");
        std::fs::write(&path, TWO_SECTIONS).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_oscrc(&path).unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("readable by group or other") && text.contains("chmod 600"),
            "{text}"
        );
        assert!(!text.contains("fake-password"), "{text}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_oscrc(&path).unwrap(), TWO_SECTIONS);
    }

    #[test]
    #[cfg(unix)]
    fn read_oscrc_sections_never_returns_a_password() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oscrc");
        std::fs::write(&path, TWO_SECTIONS).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let sections = read_oscrc_sections(&path).unwrap();
        assert_eq!(sections.len(), 2);
        assert_eq!(
            sections[0].username.as_deref(),
            Some("fakeuser@example.com")
        );
        assert!(!format!("{sections:?}").contains("fake-password"));
    }

    #[test]
    fn parse_oscrc_refuses_userinfo_in_the_apiurl_without_echo() {
        for text in [
            "[general]
apiurl = https://user:fake-secret-1@api.example.com
",
            "[https://other:fake-secret-2@obs.example.com]
user = otheruser
",
        ] {
            let err = parse_oscrc(text, &oscrc_path()).unwrap_err();
            assert!(
                err.context.contains("must not contain userinfo"),
                "{}",
                err.context
            );
            assert!(!err.context.contains("fake-secret"), "{}", err.context);
        }
    }

    #[test]
    #[cfg(unix)]
    fn read_oscrc_accepts_exactly_the_cap_and_refuses_one_byte_over() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oscrc");
        std::fs::write(&path, "a".repeat(64 * 1024)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_oscrc(&path).unwrap().len(), 64 * 1024);
        std::fs::write(&path, "a".repeat(64 * 1024 + 1)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err = read_oscrc(&path).unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
    }

    #[test]
    #[cfg(unix)]
    fn read_oscrc_refuses_a_directory_as_not_a_regular_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let err = read_oscrc(dir.path()).unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
    }

    #[test]
    fn oscrc_readable_distinguishes_missing_from_unstattable() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!oscrc_readable(&dir.path().join("oscrc")).unwrap());
        let file = dir.path().join("file");
        std::fs::write(&file, "[general]\n").unwrap();
        assert!(oscrc_readable(&file).unwrap());
        // A path through a regular file cannot be statted: that
        // is an error, never "no oscrc file found". Windows
        // reports that stat as NotFound, so the leg is unix-only.
        #[cfg(unix)]
        {
            let err = oscrc_readable(&file.join("oscrc")).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError);
            assert!(err.context.contains("cannot stat oscrc"), "{}", err.context);
        }
    }

    #[test]
    fn parse_continuation_line_extends_the_previous_value() {
        let sections = parse_oscrc(
            "[https://api.opensuse.org]\nuser = fake\n user@example.com\n",
            &oscrc_path(),
        )
        .unwrap();
        assert_eq!(
            sections[0].username,
            Some("fake\nuser@example.com".to_string())
        );
        // A blank line ends the value: a later indented line
        // extends nothing and fails closed.
        let err = parse_oscrc(
            "[https://api.opensuse.org]\nuser = fake\n\n user@example.com\n",
            &oscrc_path(),
        )
        .unwrap_err();
        assert!(err.context.contains("line 4"), "{}", err.context);
    }

    #[test]
    fn parse_inline_comment_needs_whitespace_before_it() {
        // A `#`/`;` glued to a value is part of the value; one
        // preceded by whitespace starts a comment.
        for (line, username) in [
            ("user = fake#user", "fake#user"),
            ("user = fake;user", "fake;user"),
            ("user = fake # note", "fake"),
            ("user = fake ; note", "fake"),
        ] {
            let text = format!("[https://api.opensuse.org]\n{line}\n");
            let sections = parse_oscrc(&text, &oscrc_path()).unwrap();
            assert_eq!(sections[0].username, Some(username.to_string()), "{line}");
        }
    }

    #[test]
    fn parse_two_sections_returns_both_with_usernames() {
        let sections = parse_oscrc(TWO_SECTIONS, &oscrc_path()).unwrap();
        assert_eq!(
            sections,
            vec![
                OscrcSection {
                    apiurl: "https://api.opensuse.org".to_string(),
                    username: Some("fakeuser@example.com".to_string()),
                    aliases: None,
                },
                OscrcSection {
                    apiurl: "https://obs.example.com".to_string(),
                    username: Some("otheruser".to_string()),
                    aliases: None,
                },
            ]
        );
    }

    #[test]
    fn parse_never_retains_a_password() {
        let sections = parse_oscrc(TWO_SECTIONS, &oscrc_path()).unwrap();
        let rendered = format!("{sections:?}");
        assert!(!rendered.contains("fake-password-7XQ2"), "{rendered}");
        assert!(!rendered.contains("fake-password-9ZQ4"), "{rendered}");
    }

    #[test]
    fn parse_section_without_user_has_no_username() {
        let sections = parse_oscrc(
            "[general]\napiurl = https://api.opensuse.org\n\n[https://api.opensuse.org]\npass = fake-password-7XQ2\n",
            &oscrc_path(),
        )
        .unwrap();
        assert_eq!(
            sections,
            vec![OscrcSection {
                apiurl: "https://api.opensuse.org".to_string(),
                username: None,
                aliases: None,
            }]
        );
    }

    #[test]
    fn parse_general_only_uses_its_apiurl() {
        let sections = parse_oscrc(
            "[general]\napiurl = https://api.opensuse.org\nuser = fakeuser@example.com\n",
            &oscrc_path(),
        )
        .unwrap();
        assert_eq!(
            sections,
            vec![OscrcSection {
                apiurl: "https://api.opensuse.org".to_string(),
                username: Some("fakeuser@example.com".to_string()),
                aliases: None,
            }]
        );
    }

    #[test]
    fn parse_general_and_section_merge_by_apiurl() {
        // The general section names the URL; the URL-named section
        // carries the username. One merged entry, username kept.
        let sections = parse_oscrc(
            "[general]\napiurl = https://api.opensuse.org\n\n[https://api.opensuse.org]\nuser = fakeuser@example.com\npass = fake-password-7XQ2\n",
            &oscrc_path(),
        )
        .unwrap();
        assert_eq!(
            sections,
            vec![OscrcSection {
                apiurl: "https://api.opensuse.org".to_string(),
                username: Some("fakeuser@example.com".to_string()),
                aliases: None,
            }]
        );
    }

    #[test]
    fn parse_ignores_non_instance_sections() {
        let sections = parse_oscrc(
            "[general]\napiurl = https://api.opensuse.org\nuser = fakeuser@example.com\n\n[unrelated]\nuser = nobody\n",
            &oscrc_path(),
        )
        .unwrap();
        assert_eq!(sections.len(), 1);
        assert_eq!(sections[0].apiurl, "https://api.opensuse.org");
    }

    #[test]
    fn parse_malformed_line_fails_closed_without_content() {
        let marker = "MARKER-NOT-A-SECRET-123";
        let text = format!("[general]\napiurl = https://api.opensuse.org\nbogus line {marker}\n");
        let err = parse_oscrc(&text, &oscrc_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("line 3"), "{}", err.context);
        assert!(
            !err.context.contains(marker),
            "error must not echo the line: {}",
            err.context
        );
    }

    #[test]
    fn parse_key_before_section_fails_closed() {
        let err = parse_oscrc("user = fakeuser@example.com\n", &oscrc_path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("line 1"), "{}", err.context);
    }

    #[test]
    fn parse_duplicate_section_fails_closed() {
        let err = parse_oscrc(
            "[general]\napiurl = https://api.opensuse.org\n[general]\napiurl = https://api.opensuse.org\n",
            &oscrc_path(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("duplicate"), "{}", err.context);
    }

    #[test]
    fn parse_duplicate_key_fails_closed() {
        let err = parse_oscrc(
            "[https://api.opensuse.org]\nuser = first\nuser = second\n",
            &oscrc_path(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("duplicate oscrc key"),
            "{}",
            err.context
        );
        assert!(!err.context.contains("first"), "{}", err.context);
    }

    #[test]
    fn parse_conflicting_username_for_one_apiurl_fails_closed() {
        let err = parse_oscrc(
            "[general]\napiurl = https://api.opensuse.org\nuser = first\n[https://api.opensuse.org]\nuser = second\n",
            &oscrc_path(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("conflicting"), "{}", err.context);
        // A spelling variant of the same apiurl conflicts too.
        let err = parse_oscrc(
            "[general]\napiurl = https://API.opensuse.org:443/\nuser = first\n[https://api.opensuse.org]\nuser = second\n",
            &oscrc_path(),
        )
        .unwrap_err();
        assert!(err.context.contains("conflicting"), "{}", err.context);
        // An exact-match apiurl the URL parser rejects still
        // conflicts instead of splitting into two sections.
        let err = parse_oscrc(
            "[general]\napiurl = https://api.opensuse.org:99999\nuser = first\n[https://api.opensuse.org:99999]\nuser = second\n",
            &oscrc_path(),
        )
        .unwrap_err();
        assert!(err.context.contains("conflicting"), "{}", err.context);
        // The same identity across sections merges cleanly.
        let sections = parse_oscrc(
            "[general]\napiurl = https://api.opensuse.org\nuser = first\n[https://api.opensuse.org]\nuser = first\n",
            &oscrc_path(),
        )
        .unwrap();
        assert_eq!(sections[0].username.as_deref(), Some("first"));
    }

    #[test]
    fn parse_unclosed_section_fails_closed() {
        let err = parse_oscrc(
            "[general\napiurl = https://api.opensuse.org\n",
            &oscrc_path(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("line 1"), "{}", err.context);
    }

    #[test]
    fn parse_skips_indented_comment_lines() {
        // Indented comments are comments in configparser, never continuation text.
        let sections = parse_oscrc(
            "  # leading note\n[https://api.opensuse.org]\n\t; section note\nuser = fakeuser\n    # trailing note\npass = fake-password-7XQ2\n",
            &oscrc_path(),
        )
        .unwrap();
        assert_eq!(
            sections,
            vec![OscrcSection {
                apiurl: "https://api.opensuse.org".to_string(),
                username: Some("fakeuser".to_string()),
                aliases: None,
            }]
        );
    }

    #[test]
    fn parse_empty_file_returns_no_sections() {
        assert_eq!(parse_oscrc("", &oscrc_path()).unwrap(), Vec::new());
        assert_eq!(
            parse_oscrc("# only a comment\n", &oscrc_path()).unwrap(),
            Vec::new()
        );
    }

    /// Absolute fake homes for the path-resolution test: unix
    /// paths on unix, drive-letter paths on Windows — a bare `/xdg`
    /// is not absolute on Windows, so the unix spelling would fall
    /// through to the home default there.
    #[cfg(unix)]
    const TEST_HOME: &str = "/home/u";
    #[cfg(windows)]
    const TEST_HOME: &str = r"C:\Users\u";
    #[cfg(unix)]
    const TEST_XDG: &str = "/xdg";
    #[cfg(windows)]
    const TEST_XDG: &str = r"C:\xdg";

    #[test]
    fn resolve_oscrc_path_prefers_xdg() {
        assert_eq!(
            resolve_oscrc_path(Some(TEST_XDG), Some(TEST_HOME)).unwrap(),
            PathBuf::from(TEST_XDG).join("osc").join("oscrc")
        );
        assert_eq!(
            resolve_oscrc_path(None, Some(TEST_HOME)).unwrap(),
            PathBuf::from(TEST_HOME)
                .join(".config")
                .join("osc")
                .join("oscrc")
        );
        assert_eq!(
            resolve_oscrc_path(Some("relative/xdg"), Some(TEST_HOME)).unwrap(),
            PathBuf::from(TEST_HOME)
                .join(".config")
                .join("osc")
                .join("oscrc")
        );
        assert!(resolve_oscrc_path(None, None).is_err());
    }

    #[test]
    fn resolve_oscrc_path_refuses_a_relative_home() {
        // A relative HOME must not yield a CWD-relative lookup.
        assert!(resolve_oscrc_path(None, Some("relative/home")).is_err());
        assert!(resolve_oscrc_path(None, Some("")).is_err());
        assert!(resolve_oscrc_path(Some("relative/xdg"), Some("relative/home")).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn locate_oscrc_path_broken_default_symlink_is_an_error() {
        use crate::obs::test_support::{RestoreVar, TestTempDir};
        let home = TestTempDir::new("broken-default");
        home.keep();
        let xdg = home.0.join("xdg");
        let default = xdg.join("osc").join("oscrc");
        std::fs::create_dir_all(default.parent().unwrap()).unwrap();
        std::fs::write(home.0.join(".oscrc"), "[general]\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(home.0.join("no-such-target"), &default).unwrap();
        let _home = RestoreVar::set("HOME", home.0.to_str().unwrap());
        let _xdg = RestoreVar::set("XDG_CONFIG_HOME", xdg.to_str().unwrap());
        // A broken symlink at the default path must surface, never
        // silently fall back to the legacy file.
        let err = locate_oscrc_path().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context
                .contains(&default.to_string_lossy().into_owned()),
            "error names the default path: {}",
            err.context
        );
    }

    #[test]
    fn parse_aliases_sanitizes_like_alias_from_url() {
        // A raw `my-obs` becomes the valid geectl alias `my_obs`;
        // a token that sanitizes to nothing names none.
        let sections = parse_oscrc(
            "[https://api.opensuse.org]\nuser = fakeuser\naliases = my-obs\n",
            &oscrc_path(),
        )
        .unwrap();
        assert_eq!(sections[0].aliases, Some("my_obs".to_string()));
        let sections = parse_oscrc(
            "[https://api.opensuse.org]\nuser = fakeuser\naliases = ---\n",
            &oscrc_path(),
        )
        .unwrap();
        assert_eq!(sections[0].aliases, None);
    }

    #[test]
    fn parse_aliases_takes_the_first_token() {
        // Space-separated (the man page spelling) and
        // comma-separated (the shipped template spelling) both
        // split; the first token wins.
        for value in ["opensuse suse", "opensuse, suse", "  opensuse  "] {
            let text = format!(
                "[https://api.opensuse.org]\nuser = fakeuser\npass = fake-password-7XQ2\naliases = {value}\n"
            );
            let sections = parse_oscrc(&text, &oscrc_path()).unwrap();
            assert_eq!(
                sections,
                vec![OscrcSection {
                    apiurl: "https://api.opensuse.org".to_string(),
                    username: Some("fakeuser".to_string()),
                    aliases: Some("opensuse".to_string()),
                }],
                "aliases = {value:?}"
            );
        }
        let sections = parse_oscrc(
            "[https://api.opensuse.org]\nuser = fakeuser\naliases = , ;\n",
            &oscrc_path(),
        )
        .unwrap();
        assert_eq!(sections[0].aliases, None);
    }

    #[test]
    fn parse_aliases_ignored_in_general() {
        // `aliases` is a host option: a `[general]` entry names no
        // instance, so it never becomes the merged section's alias.
        let sections = parse_oscrc(
            "[general]\napiurl = https://api.opensuse.org\naliases = general-alias\nuser = fakeuser\n",
            &oscrc_path(),
        )
        .unwrap();
        assert_eq!(sections[0].aliases, None);
    }

    #[test]
    fn parse_general_and_section_merge_keeps_section_alias() {
        // The general section names the URL; the URL-named section
        // carries the username and the alias. One merged entry.
        let sections = parse_oscrc(
            "[general]\napiurl = https://api.opensuse.org\n\n[https://api.opensuse.org]\nuser = fakeuser@example.com\naliases = opensuse\n",
            &oscrc_path(),
        )
        .unwrap();
        assert_eq!(
            sections,
            vec![OscrcSection {
                apiurl: "https://api.opensuse.org".to_string(),
                username: Some("fakeuser@example.com".to_string()),
                aliases: Some("opensuse".to_string()),
            }]
        );
    }

    #[test]
    fn locate_oscrc_path_prefers_the_default() {
        use crate::obs::test_support::{RestoreVar, TestTempDir};
        let home = TestTempDir::new("default");
        home.keep();
        let xdg = home.0.join("xdg");
        let default = xdg.join("osc").join("oscrc");
        std::fs::create_dir_all(default.parent().unwrap()).unwrap();
        std::fs::write(&default, "[general]\n").unwrap();
        std::fs::write(home.0.join(".oscrc"), "[general]\n").unwrap();
        let _home = RestoreVar::set("HOME", home.0.to_str().unwrap());
        let _xdg = RestoreVar::set("XDG_CONFIG_HOME", xdg.to_str().unwrap());
        assert_eq!(locate_oscrc_path().unwrap(), default);
    }

    #[test]
    fn locate_oscrc_path_falls_back_to_the_legacy_file() {
        use crate::obs::test_support::{RestoreVar, TestTempDir};
        let home = TestTempDir::new("legacy");
        home.keep();
        let legacy = home.0.join(".oscrc");
        std::fs::write(&legacy, "[general]\n").unwrap();
        let _home = RestoreVar::set("HOME", home.0.to_str().unwrap());
        let _xdg = RestoreVar::remove("XDG_CONFIG_HOME");
        assert_eq!(locate_oscrc_path().unwrap(), legacy);
    }

    #[test]
    fn locate_oscrc_path_names_both_paths_and_oscrc_when_neither_exists() {
        use crate::obs::test_support::{RestoreVar, TestTempDir};
        let home = TestTempDir::new("neither");
        home.keep();
        let xdg = home.0.join("xdg");
        std::fs::create_dir_all(&xdg).unwrap();
        let _home = RestoreVar::set("HOME", home.0.to_str().unwrap());
        let _xdg = RestoreVar::set("XDG_CONFIG_HOME", xdg.to_str().unwrap());
        let err = locate_oscrc_path().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("--oscrc"), "{}", err.context);
        assert!(
            err.context
                .contains(&xdg.join("osc").join("oscrc").to_string_lossy().into_owned()),
            "error names the default path: {}",
            err.context
        );
        assert!(
            err.context
                .contains(&home.0.join(".oscrc").to_string_lossy().into_owned()),
            "error names the legacy path: {}",
            err.context
        );
    }
}
