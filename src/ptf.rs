//! Program Temporary Fix release numbering.

use crate::debug::flatten_one_line;
use crate::error::{ErrorKind, GeectlError};
use crate::obs::types::DryRun;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// The old and requested Release values and whether they differ.
#[derive(Debug)]
pub struct ReleaseChange {
    pub old: String,
    pub new: String,
    pub changed: bool,
}

/// Find the only spec in the package directory.
pub fn find_single_spec(dir: &Path) -> Result<PathBuf, GeectlError> {
    let entries = std::fs::read_dir(dir).map_err(|err| spec_io("list", dir, err))?;
    let mut specs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| spec_io("list", dir, err))?;
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("spec"))
            && !entry
                .file_type()
                .map_err(|err| spec_io("inspect", &path, err))?
                .is_dir()
        {
            specs.push(path);
        }
    }
    match specs.as_slice() {
        [spec] => Ok(spec.clone()),
        [] => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("no .spec file in {}", path_text(dir)),
        )),
        _ => {
            specs.sort();
            let names: Vec<_> = specs
                .iter()
                .filter_map(|path| path.file_name())
                .map(|name| flatten_one_line(&name.to_string_lossy()))
                .collect();
            Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "several .spec files in {}: {}",
                    path_text(dir),
                    names.join(", ")
                ),
            ))
        }
    }
}

/// Preview or apply the PTF Release value in a spec file.
pub fn set_release(
    spec: &Path,
    bug: &str,
    base_build: &str,
    seq: u32,
    mode: &DryRun,
) -> Result<ReleaseChange, GeectlError> {
    let new = format_release(bug, base_build, seq)?;
    let parent = spec
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir_lock = if mode.live() {
        Some(lock_package_dir(parent)?)
    } else {
        None
    };
    let metadata = regular_spec_metadata(spec)?;
    let content = std::fs::read(spec).map_err(|err| spec_io("read", spec, err))?;
    let range = release_value_range(&content)?;
    let old_value = &content[range.clone()];
    let changed = old_value != new.as_bytes();
    let old = String::from_utf8_lossy(old_value).into_owned();
    let path_text = path_text(spec);
    if !changed {
        mode.note(&format!(
            "would skip: {path_text} already has Release `{new}`"
        ));
    } else if mode.allow(&format!("set Release in {path_text} to `{new}`")) {
        let write = || -> io::Result<_> {
            let mut temp = tempfile::NamedTempFile::new_in(parent)?;
            temp.write_all(&content[..range.start])?;
            temp.write_all(new.as_bytes())?;
            temp.write_all(&content[range.end..])?;
            temp.as_file().set_permissions(metadata.permissions())?;
            temp.as_file().sync_all()?;
            Ok(temp)
        };
        let temp = write().map_err(|err| spec_io("write", spec, err))?;
        regular_spec_metadata(spec)?;
        if std::fs::read(spec).map_err(|err| spec_io("read", spec, err))? != content {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("{path_text} changed during the rewrite"),
            )
            .with_remediation("run ptf set-release again once the spec is stable"));
        }
        temp.persist(spec)
            .map_err(|err| spec_io("replace", spec, err.error))?;
        if let Some(dir) = dir_lock.as_ref().filter(|_| cfg!(unix)) {
            let _ = dir.sync_all();
        }
    }
    Ok(ReleaseChange { old, new, changed })
}

fn lock_package_dir(dir: &Path) -> Result<std::fs::File, GeectlError> {
    // On Unix the directory inode survives the rename without a lock file.
    #[cfg(unix)]
    let file = std::fs::File::open(dir);
    // Windows uses a persistent lock outside the package sources.
    #[cfg(not(unix))]
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(std::env::temp_dir().join("geectl-ptf-release.lock"));
    let file = file.map_err(|err| spec_io("open rewrite lock for", dir, err))?;
    file.lock().map_err(|err| spec_io("lock", dir, err))?;
    Ok(file)
}

fn path_text(path: &Path) -> String {
    flatten_one_line(&path.to_string_lossy())
}

fn regular_spec_metadata(spec: &Path) -> Result<std::fs::Metadata, GeectlError> {
    let metadata = std::fs::symlink_metadata(spec).map_err(|err| spec_io("inspect", spec, err))?;
    if !metadata.is_file() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("{} is not a regular spec file", path_text(spec)),
        ));
    }
    Ok(metadata)
}

fn spec_io(action: &str, path: &Path, err: io::Error) -> GeectlError {
    let kind = match err.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::InvalidData | io::ErrorKind::NotADirectory => {
            ErrorKind::InvalidInput
        }
        _ => ErrorKind::InternalError,
    };
    GeectlError::new(kind, format!("cannot {action} {}: {err}", path_text(path)))
}

fn format_release(bug: &str, base_build: &str, seq: u32) -> Result<String, GeectlError> {
    let digits = |value: &str| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit());
    if !digits(bug) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "--bug must contain only digits",
        ));
    }
    if !base_build.split('.').all(digits) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "--base-build must be a dot-separated build number",
        ));
    }
    Ok(format!("<CI_CNT>.{base_build}.PTF.{bug}.{seq}"))
}

fn release_value_range(content: &[u8]) -> Result<std::ops::Range<usize>, GeectlError> {
    let mut offset = 0;
    let mut range = None;
    let mut continued = false;
    let mut macro_depths = [0; 3];
    let mut conditional_depth = 0usize;
    let mut inactive_depth = None;
    // A section directive inside a live conditional poisons the scan for good:
    // when the conditional is true, a Release after its %endif belongs to
    // the subpackage, not the main package, and the scanner cannot tell
    // which branch rpm takes, so the refusal stays fail-closed.
    let mut conditional_section = false;
    for raw in content.split_inclusive(|&byte| byte == b'\n') {
        let line = raw.trim_ascii_end();
        let start = offset;
        offset += raw.len();
        let previous_continued = continued || macro_depths != [0; 3];
        continued = line.ends_with(b"\\");
        scan_macro_nesting(line, &mut macro_depths);
        if previous_continued {
            continue;
        }
        let directive = line
            .trim_ascii_start()
            .split(|byte| byte.is_ascii_whitespace())
            .next()
            .unwrap_or_default();
        let literal = directive
            .get(1..)
            .and_then(|rest| {
                rest.iter()
                    .position(|&byte| byte == b'%')
                    .map(|idx| &directive[..idx + 1])
            })
            .unwrap_or(directive);
        match literal {
            b"%if" | b"%ifarch" | b"%ifnarch" | b"%ifos" | b"%ifnos" => {
                conditional_depth += 1;
                if directive == b"%if"
                    && line.trim_ascii_start()[3..].trim_ascii() == b"0"
                    && inactive_depth.is_none()
                {
                    inactive_depth = Some(conditional_depth);
                }
            }
            b"%else" | b"%elif" | b"%elifarch" | b"%elifos" | b"%endif" => {
                if inactive_depth == Some(conditional_depth) {
                    inactive_depth = None;
                }
                if literal == b"%endif" {
                    conditional_depth = conditional_depth.saturating_sub(1);
                }
            }
            _ => {}
        }
        if inactive_depth.is_some() {
            continue;
        }
        if is_spec_section(literal) {
            if conditional_depth == 0 {
                break;
            }
            conditional_section = true;
            continue;
        }
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            continue;
        };
        let tag = &line[..colon];
        if !tag.trim_ascii().eq_ignore_ascii_case(b"release") {
            continue;
        }
        if conditional_section {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "cannot identify an unconditional Release: tag after a conditional section",
            ));
        }
        if conditional_depth != 0 {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "cannot identify an unconditional Release: tag in the spec preamble",
            ));
        }
        // obs-build substitutes <CI_CNT> only on Release lines at column one.
        if tag[0].is_ascii_whitespace() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "Release: must start at the beginning of the line for OBS substitution",
            ));
        }
        if range.is_some() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "several Release: tags in the spec preamble",
            ));
        }
        let old = line[colon + 1..].trim_ascii_start();
        if continued || macro_depths != [0; 3] || old.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "Release: must have a nonempty single-line value",
            ));
        }
        let value_start = start + line.len() - old.len();
        range = Some(value_start..value_start + old.len());
    }
    range.ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            "no Release: tag in the spec preamble",
        )
    })
}

fn is_spec_section(directive: &[u8]) -> bool {
    const SECTIONS: &[&[u8]] = &[
        b"%package",
        b"%description",
        b"%prep",
        b"%generate_buildrequires",
        b"%conf",
        b"%build",
        b"%install",
        b"%check",
        b"%clean",
        b"%pre",
        b"%post",
        b"%preun",
        b"%postun",
        b"%pretrans",
        b"%posttrans",
        b"%preuntrans",
        b"%postuntrans",
        b"%trigger",
        b"%triggerin",
        b"%triggerprein",
        b"%triggerun",
        b"%triggerpostun",
        b"%filetrigger",
        b"%filetriggerin",
        b"%filetriggerun",
        b"%filetriggerpostun",
        b"%transfiletrigger",
        b"%transfiletriggerin",
        b"%transfiletriggerun",
        b"%transfiletriggerpostun",
        b"%verifyscript",
        b"%sepolicy",
        b"%files",
        b"%changelog",
        b"%patchlist",
        b"%sourcelist",
        b"%end",
    ];
    SECTIONS
        .iter()
        .any(|section| directive.eq_ignore_ascii_case(section))
}

// RPM counts braces, parentheses, and brackets independently across physical lines.
fn scan_macro_nesting(line: &[u8], depths: &mut [usize; 3]) {
    const DELIMITERS: [(u8, u8); 3] = [(b'{', b'}'), (b'(', b')'), (b'[', b']')];
    let mut bytes = line.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b'%' => {
                if bytes.next_if_eq(&b'%').is_some() {
                    continue;
                }
                for (depth, (open, _)) in depths.iter_mut().zip(DELIMITERS) {
                    if bytes.next_if_eq(&open).is_some() {
                        *depth += 1;
                        break;
                    }
                }
            }
            b'\\' => {
                bytes.next();
            }
            _ => {
                for (depth, (open, close)) in depths.iter_mut().zip(DELIMITERS) {
                    if *depth != 0 && byte == open {
                        *depth += 1;
                    } else if byte == close {
                        *depth = depth.saturating_sub(1);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_only_the_main_release_value() {
        let spec = b"Name: foo\r\n# legacy byte: \xe9\r\n%global notes %{expand:\r\nRelease: sample\r\n}\r\nrElease :   2%{?dist} \r\n%DESCRIPTION\r\nRelease: prose";
        assert_eq!(&spec[release_value_range(spec).unwrap()], b"2%{?dist}");
        let scriptlet = b"Release: 1\n%post\ncat <<EOF\nRelease: prose\nEOF\n%description\nfoo\n";
        assert_eq!(&scriptlet[release_value_range(scriptlet).unwrap()], b"1");
        let inactive = b"%if 0\nRelease: 9\n%description\n%endif\nRelease: 1\n";
        assert_eq!(&inactive[release_value_range(inactive).unwrap()], b"1");
    }

    #[test]
    fn refuses_missing_ambiguous_or_continued_release() {
        for spec in [
            "Name: foo\n%package sub\nRelease: 2\n",
            "%if 0\nRelease: 1\n%else\nRelease: 2\n%endif\n",
            "Release: 1\\\n.2\n",
            "Release: %{lua:\nprint(7)\n}\n",
            "Release: %{lua: print(7) -- %( { ) }\n}\n",
            "%if 0\nRelease: 9\n%endif\n%define reltag Release\n%{reltag}: 1\n",
            "%if%{nil} 0\nRelease: 9\n%endif\n%{expand:Release: 1}\n",
            "  Release: 1\n",
            "Release: \n",
        ] {
            assert_eq!(
                release_value_range(spec.as_bytes()).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn refuses_release_after_a_conditional_section_closes() {
        // The conditional may be true, in which case the Release after its
        // %endif belongs to the subpackage, so the refusal stays fail-closed.
        for spec in [
            "Name: foo\nVersion: 1\n%if %{with bar}\n%package bar\nSummary: bar\n%endif\nRelease: 1\n",
            "Name: foo\nVersion: 1\n%if %{with bar}\n%description bar\nSummary: bar\n%endif\nRelease: 1\n",
        ] {
            let err = release_value_range(spec.as_bytes()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(
                err.to_string().contains("tag after a conditional section"),
                "unexpected refusal: {err}"
            );
        }
    }

    #[test]
    fn refuses_release_while_a_conditional_section_is_open() {
        let inside_section = release_value_range(
            b"Name: foo\n%if %{with bar}\n%package bar\nRelease: 2\n%endif\n".as_slice(),
        )
        .unwrap_err();
        assert_eq!(inside_section.kind(), ErrorKind::InvalidInput);
        assert!(
            inside_section
                .to_string()
                .contains("tag after a conditional section"),
            "unexpected refusal: {inside_section}"
        );
        // The inner conditional closed, but the section poison never lifts.
        let inside_outer = release_value_range(
            b"Name: foo\n%if %{with a}\n%if %{with b}\n%package sub\n%endif\nRelease: 2\n%endif\n"
                .as_slice(),
        )
        .unwrap_err();
        assert_eq!(inside_outer.kind(), ErrorKind::InvalidInput);
        assert!(
            inside_outer
                .to_string()
                .contains("tag after a conditional section"),
            "unexpected refusal: {inside_outer}"
        );
        let plain_conditional =
            release_value_range(b"%if %{with a}\nRelease: 2\n%endif\n".as_slice()).unwrap_err();
        assert_eq!(plain_conditional.kind(), ErrorKind::InvalidInput);
        assert!(
            plain_conditional
                .to_string()
                .contains("tag in the spec preamble"),
            "unexpected refusal: {plain_conditional}"
        );
    }

    #[test]
    fn rejects_non_numeric_coordinates() {
        for base in ["", "3.", "3..1", "%{release}"] {
            assert!(format_release("123", base, 0).is_err());
        }
        assert!(format_release("bsc#123", "3", 0).is_err());
        assert_eq!(
            format_release("123", "3.1", 0).unwrap(),
            "<CI_CNT>.3.1.PTF.123.0"
        );
    }
}
