//! Safe destinations for server-reported download names.
//!
//! A binary name comes from the server, so it is never joined onto
//! a directory unchecked: a name with a separator or a drive
//! prefix would escape the output directory on some platform. The
//! names here are validated before the first download, and every
//! destination is confined to the output directory against its
//! resolved form, so a symlinked output directory cannot fool it.

use crate::error::{ErrorKind, GeectlError};
use crate::obs::valid_obs_filename;
use std::path::{Path, PathBuf};

/// A server-reported binary name is safe to join onto the output
/// directory when it is a valid OBS filename with no backslash, NUL,
/// or colon: `valid_obs_filename` rejects `/` and a leading `.`, the
/// backslash is the Windows separator, and NUL and `:` (a
/// drive-relative name on Windows) can never be a file name — so a
/// safe name is a single path component on every platform.
pub fn is_safe_download_name(name: &str) -> bool {
    valid_obs_filename(name) && !name.contains('\\') && !name.contains('\0') && !name.contains(':')
}

/// Join a validated binary name onto the output directory, confined
/// to it: the name is one path component (see
/// [`is_safe_download_name`]), so joining it onto the canonical
/// directory cannot escape it; the `starts_with` check is the runtime
/// proof of that, against the resolved directory — a symlinked
/// `--output` cannot fool it. The returned path keeps the caller's
/// spelling of the directory.
pub fn contained_dest(
    output: &Path,
    output_canonical: &Path,
    name: &str,
) -> Result<PathBuf, GeectlError> {
    if !is_safe_download_name(name) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid OBS binary filename: {name:?}"),
        ));
    }
    let canonical_dest = output_canonical.join(name);
    if !canonical_dest.starts_with(output_canonical) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("download name {name:?} escapes the output directory"),
        ));
    }
    Ok(output.join(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_name_safety_rejects_separators_and_reserved_names() {
        assert!(is_safe_download_name("foo-1.0-1.x86_64.rpm"));
        assert!(is_safe_download_name("_buildenv"));
        assert!(!is_safe_download_name("../../victim"));
        assert!(!is_safe_download_name("a/b.rpm"));
        assert!(!is_safe_download_name("a\\b.rpm"));
        assert!(!is_safe_download_name(".hidden"));
        assert!(!is_safe_download_name("_log"));
        assert!(!is_safe_download_name("x"));
        assert!(!is_safe_download_name("C:"));
        assert!(!is_safe_download_name("a:b.rpm"));
        assert!(!is_safe_download_name("a\0b.rpm"));
    }

    #[test]
    fn contained_dest_keeps_the_caller_spelling_and_confines() {
        let dir = crate::env::temp_dir().join(format!(
            "geectl-download-test-{}-contained",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let canonical = std::fs::canonicalize(&dir).unwrap();
        assert_eq!(
            contained_dest(&dir, &canonical, "foo.rpm").unwrap(),
            dir.join("foo.rpm")
        );
        assert!(contained_dest(&dir, &canonical, "../foo.rpm").is_err());
        assert!(contained_dest(&dir, &canonical, "a\\b.rpm").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
