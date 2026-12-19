//! Reading a source RPM for `import-srcpkg`: the package
//! metadata and the payload files, validated before anything
//! is written.
//!
//! The payload is read with the `rpm` crate (the dedicated
//! library for the format). A source RPM carries flat regular
//! files (the spec and its sources); anything else — a
//! directory, a symlink, a device, a nested path, a duplicate
//! or case-colliding name, an OBS-invalid name, a ghost —
//! refuses the import before any
//! file is written, so extraction can never write outside the
//! checkout or through a link.

use crate::error::{ErrorKind, GeectlError};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

/// At most this many payload files: a source package carries a
/// spec and its sources, never thousands of files.
const MAX_SRPM_FILES: usize = 4096;
/// At most this many payload bytes in total.
const MAX_SRPM_BYTES: u64 = 1024 * 1024 * 1024;

/// One source RPM, read and validated: its metadata and its
/// payload files with their content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcePackage {
    /// The package name from the header.
    pub name: String,
    /// The summary, when the header carries one.
    pub summary: Option<String>,
    /// The description, when the header carries one.
    pub description: Option<String>,
    /// The URL, when the header carries one.
    pub url: Option<String>,
    /// The payload files, in payload order.
    pub files: Vec<SourceFile>,
}

/// One payload file of a source RPM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFile {
    /// The file name, flat (no directory component).
    pub name: String,
    /// The file content.
    pub content: Vec<u8>,
    /// The permission bits from the header.
    pub permissions: u16,
}

fn invalid(message: String) -> GeectlError {
    GeectlError::new(ErrorKind::InvalidInput, message)
}

/// Read and validate the source RPM at `path`. A binary RPM, a
/// malformed payload, or an entry that is not a flat regular
/// file is invalid input, never a partial read.
pub fn read_source_package(path: &Path) -> Result<SourcePackage, GeectlError> {
    let package = rpm::Package::open(path).map_err(|e| {
        invalid(format!(
            "cannot read {} as an RPM package: {e}",
            path.display()
        ))
    })?;
    let is_source = package.metadata.is_source_package()
        || package.metadata.get_arch().is_ok_and(|arch| arch == "src");
    if !is_source {
        return Err(invalid(format!("{} is not a source RPM", path.display())));
    }
    let name = package
        .metadata
        .get_name()
        .map_err(|e| invalid(format!("source RPM has no package name: {e}")))?
        .to_string();
    let report = package
        .check_digests()
        .map_err(|e| invalid(format!("cannot verify the source RPM digests: {e}")))?;
    // The uncompressed-payload (alt) digests are not checked:
    // the rpm crate computes them over the compressed payload,
    // so they mismatch on well-formed packages.
    let statuses = [
        &report.header_sha1,
        &report.header_sha256,
        &report.header_sha3_256,
        &report.payload_sha256,
        &report.payload_sha512,
        &report.payload_sha3_256,
    ];
    if statuses.iter().any(|status| status.is_mismatch()) {
        return Err(invalid(
            "source RPM digest mismatch: the payload does not match its header".to_string(),
        ));
    }
    // Bound count and total size from the header before any
    // payload content is decompressed into memory.
    let header_entries = package
        .metadata
        .get_file_entries()
        .map_err(|e| invalid(format!("cannot read the source RPM file list: {e}")))?;
    if header_entries.len() > MAX_SRPM_FILES {
        return Err(invalid(format!(
            "source RPM carries more than {MAX_SRPM_FILES} files"
        )));
    }
    let header_total: u64 = header_entries
        .iter()
        .map(|entry| entry.size() as u64)
        .fold(0u64, u64::saturating_add);
    if header_total > MAX_SRPM_BYTES {
        return Err(invalid(format!(
            "source RPM payload is larger than {MAX_SRPM_BYTES} bytes"
        )));
    }
    let summary = package.metadata.get_summary().ok().map(str::to_string);
    let description = package.metadata.get_description().ok().map(str::to_string);
    let url = package.metadata.get_url().ok().map(str::to_string);
    let mut files = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut total: u64 = 0;
    let entries = package
        .files()
        .map_err(|e| invalid(format!("cannot read the source RPM payload: {e}")))?;
    for entry in entries {
        let file =
            entry.map_err(|e| invalid(format!("cannot read the source RPM payload: {e}")))?;
        let metadata = &file.metadata;
        if metadata.file_type() != rpm::FileType::Regular {
            return Err(invalid(format!(
                "source RPM entry {:?} is not a regular file",
                metadata.path().display().to_string()
            )));
        }
        let name = metadata.basename().to_string();
        validate_source_file_name(&name, metadata.dirname())?;
        if !seen.insert(name.clone()) {
            return Err(invalid(format!("source RPM carries {name:?} twice")));
        }
        let content = file
            .content()
            .ok_or_else(|| invalid(format!("source RPM entry {name:?} has no payload content")))?;
        total = total
            .checked_add(content.len() as u64)
            .ok_or_else(|| invalid("source RPM payload size overflows".to_string()))?;
        if total > MAX_SRPM_BYTES {
            return Err(invalid(format!(
                "source RPM payload is larger than {MAX_SRPM_BYTES} bytes"
            )));
        }
        files.push(SourceFile {
            name,
            content: content.to_vec(),
            permissions: metadata.permissions(),
        });
        if files.len() > MAX_SRPM_FILES {
            return Err(invalid(format!(
                "source RPM carries more than {MAX_SRPM_FILES} files"
            )));
        }
    }
    if files.is_empty() {
        return Err(invalid("source RPM carries no files".to_string()));
    }
    let names: Vec<&str> = files.iter().map(|file| file.name.as_str()).collect();
    crate::working_copy::check_file_names(&names)?;
    Ok(SourcePackage {
        name,
        summary,
        description,
        url,
        files,
    })
}

/// A payload entry is a flat file name: no directory component
/// (the source RPM dirname is empty or `.`), no separators, no
/// dot names, no control characters.
fn validate_source_file_name(name: &str, dirname: &str) -> Result<(), GeectlError> {
    if !dirname.is_empty() && dirname != "." && dirname != "./" && dirname != "/" {
        return Err(invalid(format!(
            "source RPM entry {dirname:?}/{name:?} is not a flat file"
        )));
    }
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.chars().any(char::is_control)
    {
        return Err(invalid(format!(
            "source RPM entry name is not a plain file name: {name:?}"
        )));
    }
    Ok(())
}

/// Write `files` into `dir`, which must already exist. A file
/// that already exists with different content refuses unless
/// `overwrite`; an identical file is left alone. Every file
/// is checked before any is written, so a refusal writes
/// nothing. Returns the names written or already identical.
pub fn extract_source_files(
    dir: &Path,
    files: &[SourceFile],
    overwrite: bool,
) -> Result<Vec<String>, GeectlError> {
    for file in files {
        validate_source_file_name(&file.name, "")?;
        let dest = dir.join(&file.name);
        if let Ok(meta) = dest.symlink_metadata() {
            if meta.file_type().is_dir() || meta.file_type().is_symlink() {
                return Err(invalid(format!(
                    "cannot extract {:?}: a directory or symlink is in the way",
                    file.name
                )));
            }
            if !overwrite {
                let existing = std::fs::read(&dest).map_err(|e| {
                    GeectlError::new(
                        ErrorKind::InternalError,
                        format!("cannot read {}: {e}", dest.display()),
                    )
                })?;
                if existing != file.content {
                    return Err(GeectlError::new(
                        ErrorKind::AlreadyExists,
                        format!(
                            "{:?} already exists with different content (pass --delete-old-files to replace the package files)",
                            file.name
                        ),
                    ));
                }
            }
        }
    }
    let mut names = Vec::new();
    for file in files {
        let dest = dir.join(&file.name);
        if dest.symlink_metadata().is_ok_and(|meta| meta.is_file())
            && std::fs::read(&dest).is_ok_and(|existing| existing == file.content)
        {
            names.push(file.name.clone());
            continue;
        }
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&dest)
            .map_err(|e| {
                GeectlError::new(
                    ErrorKind::InternalError,
                    format!("cannot write {}: {e}", dest.display()),
                )
            })?;
        out.write_all(&file.content).map_err(|e| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot write {}: {e}", dest.display()),
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = u32::from(file.permissions) & 0o777;
            if mode != 0 {
                let _ = out.set_permissions(std::fs::Permissions::from_mode(mode));
            }
        }
        names.push(file.name.clone());
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir() -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = crate::env::temp_dir().join(format!(
            "geectl-import-srcpkg-test-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_srpm(dir: &Path, files: &[(&str, &[u8])]) -> std::path::PathBuf {
        let mut builder = rpm::PackageBuilder::new("foo", "1.0", "MIT", "src", "Foo summary");
        builder.description("Foo description");
        builder.url("https://example.org/foo");
        for (name, content) in files {
            builder
                .with_file_contents(content.to_vec(), rpm::FileOptions::new(format!("./{name}")))
                .unwrap();
        }
        let package = builder.build().unwrap();
        let path = dir.join("foo-1.0-1.src.rpm");
        package.write_file(&path).unwrap();
        path
    }

    #[test]
    fn read_source_package_reads_metadata_and_files() {
        let dir = test_dir();
        let path = build_srpm(
            &dir,
            &[("foo.spec", b"Name: foo\n"), ("foo-1.0.tar.gz", b"tarball")],
        );
        let source = read_source_package(&path).unwrap();
        assert_eq!(source.name, "foo");
        assert_eq!(source.summary.as_deref(), Some("Foo summary"));
        assert_eq!(source.description.as_deref(), Some("Foo description"));
        assert_eq!(source.url.as_deref(), Some("https://example.org/foo"));
        assert_eq!(source.files.len(), 2);
        let spec = source
            .files
            .iter()
            .find(|file| file.name == "foo.spec")
            .unwrap();
        assert_eq!(spec.content, b"Name: foo\n");
    }

    #[test]
    fn read_source_package_refuses_a_binary_rpm() {
        let dir = test_dir();
        let mut builder = rpm::PackageBuilder::new("foo", "1.0", "MIT", "x86_64", "Foo summary");
        builder
            .with_file_contents(b"binary".to_vec(), rpm::FileOptions::new("/usr/bin/foo"))
            .unwrap();
        let package = builder.build().unwrap();
        let path = dir.join("foo-1.0-1.x86_64.rpm");
        package.write_file(&path).unwrap();
        assert!(read_source_package(&path).is_err());
    }

    #[test]
    fn read_source_package_refuses_a_nested_entry() {
        let dir = test_dir();
        let path = build_srpm(&dir, &[("sub/foo.spec", b"Name: foo\n")]);
        assert!(read_source_package(&path).is_err());
    }

    #[test]
    fn read_source_package_refuses_obs_invalid_and_colliding_names() {
        let dir = test_dir();
        for files in [
            vec![(".hidden", &b"x"[..]), ("foo.spec", b"Name: foo\n")],
            vec![("_meta", &b"x"[..]), ("foo.spec", b"Name: foo\n")],
            vec![("a", &b"x"[..]), ("foo.spec", b"Name: foo\n")],
            vec![
                ("Foo.txt", &b"x"[..]),
                ("foo.txt", b"y"),
                ("foo.spec", b"Name: foo\n"),
            ],
        ] {
            let path = build_srpm(&dir, &files);
            assert!(read_source_package(&path).is_err(), "{files:?}");
        }
    }

    #[test]
    fn extract_refuses_different_existing_content_without_overwrite() {
        let dir = test_dir();
        std::fs::write(dir.join("foo.spec"), b"old").unwrap();
        let files = vec![SourceFile {
            name: "foo.spec".to_string(),
            content: b"new".to_vec(),
            permissions: 0o644,
        }];
        assert!(extract_source_files(&dir, &files, false).is_err());
        assert_eq!(std::fs::read(dir.join("foo.spec")).unwrap(), b"old");
        let names = extract_source_files(&dir, &files, true).unwrap();
        assert_eq!(names, ["foo.spec"]);
        assert_eq!(std::fs::read(dir.join("foo.spec")).unwrap(), b"new");
    }

    #[cfg(unix)]
    #[test]
    fn extract_refuses_a_symlink_in_the_way() {
        let dir = test_dir();
        std::os::unix::fs::symlink("/etc/passwd", dir.join("foo.spec")).unwrap();
        let files = vec![SourceFile {
            name: "foo.spec".to_string(),
            content: b"new".to_vec(),
            permissions: 0o644,
        }];
        assert!(extract_source_files(&dir, &files, true).is_err());
    }
}
