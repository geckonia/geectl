//! Reading a source RPM for `import-srcpkg`: the package
//! metadata and the payload files, validated before anything
//! is written.
//!
//! The payload is read with the `rpm` crate (the dedicated
//! library for the format), through `crate::rpm::read_package`:
//! the bounded header validation shared with the soname audit
//! runs before the crate parses anything, and the crate parses
//! the same validated bytes, so a malformed or oversized header
//! refuses with a structured error before extraction or any OBS
//! write, in dry-run too. A source RPM carries flat regular
//! files (the spec and its sources); anything else — a
//! directory, a symlink, a device, a nested path, a duplicate
//! or case-colliding name, an OBS-invalid name, a ghost —
//! refuses the import before any
//! file is written, so extraction can never write outside the
//! checkout or through a link.

use crate::error::{ErrorKind, GeectlError};
use std::collections::BTreeSet;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// At most this many payload files: a source package carries a
/// spec and its sources, never thousands of files.
const MAX_SRPM_FILES: usize = 4096;
/// At most this many payload bytes in total.
const MAX_SRPM_BYTES: u64 = 1024 * 1024 * 1024;
/// At most this many payload bytes as stored — compressed, with
/// the cpio record headers and padding. The slack over
/// `MAX_SRPM_BYTES` covers that overhead for a package at the
/// content limit: a few hundred bytes per file at most
/// `MAX_SRPM_FILES` files, plus compression expansion on
/// incompressible content. The bound runs while the file is
/// read, before the crate holds the payload whole.
const MAX_SRPM_PAYLOAD_BYTES: u64 = MAX_SRPM_BYTES + 16 * 1024 * 1024;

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
    // Bounded header validation first, on the same bytes the
    // crate then parses — never Package::open, which hands the
    // declared header sizes to the crate unchecked.
    let package = crate::rpm::read_package(path, MAX_SRPM_PAYLOAD_BYTES)?;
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
    // Payload claims before extraction: the crate's streaming
    // reader allocates from a legacy cpio entry's claimed name
    // size before checking it, so the shared claim scan judges
    // entry names and claimed content against the source
    // bounds first. Source file names are flat and short; the
    // path bound is the cpio name bound, not a name policy.
    let compressor = package
        .metadata
        .get_payload_compressor()
        .map_err(|e| invalid(format!("cannot read the source RPM payload: {e}")))?;
    let payload_entries =
        crate::rpm::rpm_payload_entries_by_format(&package.metadata, &header_entries);
    let (_, payload_claims) = crate::rpm::validate_rpm_payload_claims_by_format(
        &package.payload,
        0,
        compressor,
        &payload_entries,
        &crate::rpm::RpmPayloadClaimBounds {
            max_payload_bytes: MAX_SRPM_BYTES,
            max_path_bytes: 4096,
        },
    );
    payload_claims.map_err(|error| invalid(error.to_string()))?;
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
        // A colon is a Windows drive prefix or alternate
        // stream separator: joining `C:example.spec` would
        // replace the checkout prefix.
        || name.contains(':')
        || !crate::working_copy::portable_file_name(name)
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
/// `overwrite`; an identical file keeps its content but
/// still takes the SRPM permissions, so a mode-only change
/// (644 -> 755) is imported and staged. Every file
/// is checked before any is written, so a validation refusal
/// writes nothing. A destination absent at validation is
/// created exclusively, so one that appears in between
/// refuses instead of being replaced; an existing
/// destination is compared and, with `overwrite`, truncated
/// through the same validated no-follow handle, never
/// reopened by path. Returns the names written or already
/// identical.
pub fn extract_source_files(
    dir: &Path,
    files: &[SourceFile],
    overwrite: bool,
) -> Result<Vec<String>, GeectlError> {
    let existed = validate_destinations(dir, files, overwrite)?;
    write_source_files(dir, files, &existed, overwrite)
}

/// Check every destination before any is written: a
/// non-regular destination (a directory, a symlink, a FIFO,
/// a device) refuses before it is read, and without
/// `overwrite` an existing file with different content
/// refuses. Returns, per file, whether the destination
/// existed at validation — the write phase creates an absent
/// destination exclusively and replaces an existing one
/// through its validated handle, so the two cases must not
/// blur.
fn validate_destinations(
    dir: &Path,
    files: &[SourceFile],
    overwrite: bool,
) -> Result<Vec<bool>, GeectlError> {
    let mut existed = Vec::with_capacity(files.len());
    for file in files {
        validate_source_file_name(&file.name, "")?;
        let dest = dir.join(&file.name);
        let meta = match dest.symlink_metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                existed.push(false);
                continue;
            }
            Err(e) => {
                return Err(GeectlError::new(
                    ErrorKind::InternalError,
                    format!("cannot stat {}: {e}", dest.display()),
                ));
            }
        };
        if !meta.is_file() {
            return Err(not_regular_destination(file));
        }
        if overwrite {
            existed.push(true);
            continue;
        }
        // Compare through a no-follow non-blocking handle: a
        // destination swapped after the metadata check refuses
        // at the open or the type check, before any read can
        // follow a link or block on a FIFO.
        let mut handle = match open_destination(&dest, DestinationAccess::Read) {
            Ok(handle) => handle,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                existed.push(false);
                continue;
            }
            Err(e) => return Err(destination_open_error(&dest, file, &e)),
        };
        let existing_len = validate_destination_handle(&handle, &dest, file)?;
        if !handle_matches(&mut handle, &dest, &file.content, existing_len)? {
            return Err(different_existing_destination(file));
        }
        existed.push(true);
    }
    Ok(existed)
}

/// Write every file after [`validate_destinations`]: an
/// absent destination is created with `create_new`, an
/// existing one is replaced through its validated handle.
fn write_source_files(
    dir: &Path,
    files: &[SourceFile],
    existed: &[bool],
    overwrite: bool,
) -> Result<Vec<String>, GeectlError> {
    let mut names = Vec::with_capacity(files.len());
    for (file, &existed) in files.iter().zip(existed) {
        let dest = dir.join(&file.name);
        if existed {
            replace_destination(&dest, file, overwrite)?;
        } else {
            create_destination(&dest, file)?;
        }
        names.push(file.name.clone());
    }
    Ok(names)
}

/// Create a destination that was absent at validation,
/// exclusively: a file that appeared in between fails the
/// creation and keeps its contents, whatever they are and
/// whether or not `overwrite` is set — it was never
/// validated as a file this import may replace, and a retry
/// validates it as an existing destination.
fn create_destination(dest: &Path, file: &SourceFile) -> Result<(), GeectlError> {
    let mut out = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                GeectlError::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "{:?} appeared during extraction; refusing to replace it",
                        file.name
                    ),
                )
            } else {
                GeectlError::new(
                    ErrorKind::InternalError,
                    format!("cannot write {}: {e}", dest.display()),
                )
            }
        })?;
    out.write_all(&file.content).map_err(|e| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!("cannot write {}: {e}", dest.display()),
        )
    })?;
    apply_permissions(&out, dest, file)
}

/// Replace a destination that existed at validation. The
/// no-follow non-blocking handle is validated as a regular
/// file before it is read, and replacement truncates that
/// same handle — the path is never reopened, so a
/// destination swapped after validation cannot redirect the
/// write through a symlink or block it on a FIFO.
fn replace_destination(dest: &Path, file: &SourceFile, overwrite: bool) -> Result<(), GeectlError> {
    match open_destination(dest, DestinationAccess::ReadWrite) {
        Ok(mut handle) => {
            let existing_len = validate_destination_handle(&handle, dest, file)?;
            if handle_matches(&mut handle, dest, &file.content, existing_len)? {
                return apply_permissions(&handle, dest, file);
            }
            if !overwrite {
                return Err(different_existing_destination(file));
            }
            truncate_and_write(&mut handle, dest, file)
        }
        // Deleted since validation: create it exclusively, as
        // an absent destination; one that reappears in between
        // refuses in `create_destination`.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create_destination(dest, file),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            replace_destination_access_denied(dest, file, overwrite, &e)
        }
        Err(e) => Err(destination_open_error(dest, file, &e)),
    }
}

/// Replacement when the read-write open is denied: a
/// read-only destination still compares (identical content
/// takes the SRPM permissions through the read handle, and
/// different content refuses without `overwrite`), and a
/// write-only destination still replaces under `overwrite`
/// through a validated write handle. Neither fallback
/// truncates a file that was not validated regular on the
/// handle being written.
fn replace_destination_access_denied(
    dest: &Path,
    file: &SourceFile,
    overwrite: bool,
    denied: &std::io::Error,
) -> Result<(), GeectlError> {
    match open_destination(dest, DestinationAccess::Read) {
        Ok(mut handle) => {
            let existing_len = validate_destination_handle(&handle, dest, file)?;
            if handle_matches(&mut handle, dest, &file.content, existing_len)? {
                return apply_permissions(&handle, dest, file);
            }
            if !overwrite {
                return Err(different_existing_destination(file));
            }
            write_only_destination(dest, file)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create_destination(dest, file),
        Err(_) if overwrite && dest.symlink_metadata().is_ok_and(|meta| meta.is_file()) => {
            write_only_destination(dest, file)
        }
        Err(_) => Err(destination_open_error(dest, file, denied)),
    }
}

/// Replace through a write-only handle, validated regular
/// before it is truncated. Only reached under `overwrite`,
/// where the content comparison does not gate the write.
fn write_only_destination(dest: &Path, file: &SourceFile) -> Result<(), GeectlError> {
    match open_destination(dest, DestinationAccess::Write) {
        Ok(mut handle) => {
            validate_destination_handle(&handle, dest, file)?;
            truncate_and_write(&mut handle, dest, file)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => create_destination(dest, file),
        Err(e) => Err(destination_open_error(dest, file, &e)),
    }
}

/// Truncate the validated handle and write the SRPM content
/// through it, then apply the SRPM permissions.
fn truncate_and_write(
    handle: &mut std::fs::File,
    dest: &Path,
    file: &SourceFile,
) -> Result<(), GeectlError> {
    let write_error = |e: std::io::Error| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!("cannot write {}: {e}", dest.display()),
        )
    };
    handle.set_len(0).map_err(write_error)?;
    handle.seek(SeekFrom::Start(0)).map_err(write_error)?;
    handle.write_all(&file.content).map_err(write_error)?;
    apply_permissions(handle, dest, file)
}

/// The access a destination handle is opened with.
enum DestinationAccess {
    Read,
    ReadWrite,
    Write,
}

/// Open a destination without following a symlink and
/// without blocking on a FIFO: `O_NOFOLLOW | O_NONBLOCK` on
/// unix, `FILE_FLAG_OPEN_REPARSE_POINT` on Windows (the link
/// itself opens and the type check refuses it). Other
/// platforms open plainly and the type check refuses a link
/// where the platform reports one.
fn open_destination(dest: &Path, access: DestinationAccess) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    match access {
        DestinationAccess::Read => {
            options.read(true);
        }
        DestinationAccess::ReadWrite => {
            options.read(true).write(true);
        }
        DestinationAccess::Write => {
            options.write(true);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT (0x00200000): open the
        // link itself, not its target.
        options.custom_flags(0x0020_0000);
    }
    options.open(dest)
}

/// Refuse a destination handle that is not a regular file,
/// before it is read or truncated; returns its length for
/// the content comparison.
fn validate_destination_handle(
    handle: &std::fs::File,
    dest: &Path,
    file: &SourceFile,
) -> Result<u64, GeectlError> {
    let meta = handle.metadata().map_err(|e| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!("cannot stat {}: {e}", dest.display()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(not_regular_destination(file));
    }
    Ok(meta.len())
}

/// Whether the validated handle's content is exactly
/// `content`. A length mismatch is different content without
/// reading; an equal length reads at most that many bytes,
/// so a destination larger than the SRPM file is never
/// buffered whole.
fn handle_matches(
    handle: &mut std::fs::File,
    dest: &Path,
    content: &[u8],
    existing_len: u64,
) -> Result<bool, GeectlError> {
    if existing_len != content.len() as u64 {
        return Ok(false);
    }
    let mut existing = Vec::new();
    Read::by_ref(handle)
        .take(content.len() as u64)
        .read_to_end(&mut existing)
        .map_err(|e| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("cannot read {}: {e}", dest.display()),
            )
        })?;
    Ok(existing == content)
}

/// Classify a failed destination open: a destination that
/// is not a regular file — a symlink the no-follow open
/// refused, a directory, a FIFO with no reader — is invalid
/// input, not an internal error. The metadata check only
/// classifies; the handle checks are what refuse the write.
fn destination_open_error(dest: &Path, file: &SourceFile, error: &std::io::Error) -> GeectlError {
    if dest.symlink_metadata().is_ok_and(|meta| !meta.is_file()) {
        not_regular_destination(file)
    } else {
        GeectlError::new(
            ErrorKind::InternalError,
            format!("cannot open {}: {error}", dest.display()),
        )
    }
}

fn not_regular_destination(file: &SourceFile) -> GeectlError {
    invalid(format!(
        "cannot extract {:?}: not a regular file",
        file.name
    ))
}

fn different_existing_destination(file: &SourceFile) -> GeectlError {
    GeectlError::new(
        ErrorKind::AlreadyExists,
        format!(
            "{:?} already exists with different content (pass --delete-old-files to replace the package files)",
            file.name
        ),
    )
}

/// Apply the SRPM permissions to an extracted file. A zero
/// mode carries no permission information and leaves the
/// file as written; any other mode is set exactly, and a
/// failure is an error rather than a silently wrong mode.
fn apply_permissions(
    handle: &std::fs::File,
    dest: &Path,
    file: &SourceFile,
) -> Result<(), GeectlError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = u32::from(file.permissions) & 0o777;
        if mode != 0 {
            handle
                .set_permissions(std::fs::Permissions::from_mode(mode))
                .map_err(|e| {
                    GeectlError::new(
                        ErrorKind::InternalError,
                        format!("cannot set permissions on {}: {e}", dest.display()),
                    )
                })?;
        }
    }
    #[cfg(not(unix))]
    let _ = (handle, dest, file);
    Ok(())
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
            vec![("C:example.spec", &b"x"[..]), ("foo.spec", b"Name: foo\n")],
            vec![("a:b.spec", &b"x"[..]), ("foo.spec", b"Name: foo\n")],
            vec![("foo.spec.", &b"x"[..]), ("foo.spec", b"Name: foo\n")],
            vec![("CON.spec", &b"x"[..]), ("foo.spec", b"Name: foo\n")],
        ] {
            let path = build_srpm(&dir, &files);
            assert!(read_source_package(&path).is_err(), "{files:?}");
        }
    }

    #[test]
    fn read_source_package_refuses_a_legacy_cpio_name_claim() {
        // A legacy cpio entry claiming a 1 GiB name refuses in
        // the payload claim scan, before the streaming reader
        // allocates from the claim. The scan runs before digest
        // verification, so the patched payload reports the claim,
        // not the digest it also breaks.
        let mut builder = rpm::PackageBuilder::new("foo", "1.0", "MIT", "src", "Foo summary");
        builder.using_config(rpm::BuildConfig::v4().compression(rpm::CompressionType::None));
        builder
            .with_file_contents(b"Name: foo\n".to_vec(), rpm::FileOptions::new("./foo.spec"))
            .unwrap();
        let package = builder.build().unwrap();
        let mut bytes = Vec::new();
        package.write(&mut bytes).unwrap();
        let payload = bytes
            .windows(6)
            .position(|window| window == b"07070X" || window == b"070701")
            .expect("cpio magic");
        bytes.truncate(payload);
        bytes.extend_from_slice(b"070701");
        for field in [1u32, 0o100644, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x4000_0000, 0] {
            bytes.extend_from_slice(format!("{field:08x}").as_bytes());
        }
        let error = read_raw(&bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(
            error.to_string().contains("entry name claims"),
            "got: {error}"
        );
    }

    /// Write raw RPM bytes to a file and read them through
    /// `read_source_package`.
    fn read_raw(bytes: &[u8]) -> Result<SourcePackage, GeectlError> {
        let dir = test_dir();
        let path = dir.join("patched.src.rpm");
        std::fs::write(&path, bytes).unwrap();
        read_source_package(&path)
    }

    fn read_u32(bytes: &[u8], offset: usize) -> u32 {
        u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap())
    }

    fn patch_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    /// Offset of the main header intro in a fixture: the lead,
    /// the signature header, and its padding to a multiple of 8.
    fn main_intro(bytes: &[u8]) -> usize {
        let nindex = read_u32(bytes, 96 + 8) as usize;
        let hsize = read_u32(bytes, 96 + 12) as usize;
        let sig_len = 16 + nindex * 16 + hsize;
        96 + sig_len.div_ceil(8) * 8
    }

    /// Patch one word (0 tag, 1 type, 2 offset, 3 count) of the
    /// main-header entry carrying `tag`, finding the entry by tag
    /// instead of assuming the fixture builder's entry order.
    fn patch_main_entry(bytes: &mut [u8], tag: u32, word: usize, value: u32) {
        let intro = main_intro(bytes);
        let nindex = read_u32(bytes, intro + 8) as usize;
        for index in 0..nindex {
            let start = intro + 16 + index * 16;
            if read_u32(bytes, start) == tag {
                patch_u32(bytes, start + word * 4, value);
                return;
            }
        }
        panic!("tag {tag} not in the fixture header");
    }

    #[test]
    fn read_source_package_refuses_malformed_and_oversized_headers() {
        // The malformed and oversized header fixtures from
        // crate::rpm's tests, through the import path: the
        // bounded header validation runs before the rpm crate
        // parses anything, so each fixture refuses with the
        // bounded-validation error — not a parser panic, an
        // allocation from the declared sizes, or a later
        // source-package refusal. read_source_package is the
        // first step of the import, in dry-run too, so the
        // refusal lands before extraction or any OBS write.
        const TAG_NAME: u32 = 1000;
        const TAG_PROVIDENAME: u32 = 1047;
        const TAG_BASENAMES: u32 = 1117;
        let base = || crate::rpm::build_rpm("foo", &["foo = 1.0"], &[("/foo.spec", 0o100644, "")]);
        let mut cases: Vec<(&str, Vec<u8>, &str)> = Vec::new();
        // Long enough to pass the lead read: the magic check,
        // not the truncation path.
        cases.push(("wrong lead magic", vec![0u8; 100], "not an RPM file"));
        let mut bytes = base();
        let intro = main_intro(&bytes);
        bytes[intro] = 0;
        cases.push(("bad main magic", bytes, "bad RPM main header magic"));
        let mut bytes = base();
        let intro = main_intro(&bytes);
        bytes[intro + 3] = 2;
        cases.push(("wrong version byte", bytes, "bad RPM main header magic"));
        let mut bytes = base();
        let intro = main_intro(&bytes);
        bytes[intro + 4] = 1;
        cases.push((
            "nonzero reserved byte",
            bytes,
            "bad RPM main header reserved bytes",
        ));
        let mut bytes = base();
        let intro = main_intro(&bytes);
        patch_u32(&mut bytes, intro + 8, 20_000);
        cases.push((
            "implausible main header size",
            bytes,
            "implausible RPM main header size",
        ));
        // 17 MiB passes the per-header cap (64 MiB) but breaks
        // the 16 MiB total across the lead and both headers.
        let mut bytes = base();
        let intro = main_intro(&bytes);
        patch_u32(&mut bytes, intro + 12, 17 * 1024 * 1024);
        cases.push(("main header past the total cap", bytes, "exceed 16 MiB"));
        // The cap is total, not main-only: a 17 MiB signature
        // header is refused before anything is allocated for it.
        let mut bytes = base();
        patch_u32(&mut bytes, 96 + 12, 17 * 1024 * 1024);
        cases.push((
            "signature header past the total cap",
            bytes,
            "exceed 16 MiB",
        ));
        let mut bytes = base();
        patch_main_entry(&mut bytes, TAG_PROVIDENAME, 3, 1_000_001);
        cases.push(("tag count over the bound", bytes, "implausible count"));
        // The count bound runs on the signature header too: the
        // crate parses numeric entries eagerly and reserves the
        // full count up front. The signed fixture's signature
        // header carries one entry; its count field is the last
        // word of the entry at offset 96 + 16.
        let mut bytes = crate::rpm::build_rpm_signed("foo", &["foo = 1.0"], &[]);
        patch_u32(&mut bytes, 96 + 16 + 12, 1_000_001);
        cases.push(("signature count over the bound", bytes, "implausible count"));
        // A negative offset would panic the crate's store
        // indexing, which takes the entry's signed offset as-is.
        let mut bytes = base();
        patch_main_entry(&mut bytes, TAG_BASENAMES, 2, 0xffff_ffff);
        cases.push(("negative entry offset", bytes, "offset outside the store"));
        // A duplicated name tag is malformed: the first copy
        // would silently win.
        let mut bytes = base();
        patch_main_entry(&mut bytes, TAG_PROVIDENAME, 0, TAG_NAME);
        cases.push(("duplicate name tag", bytes, "duplicate name tag"));
        // A file-list string-array tag stored as a plain string
        // reads leniently in the crate as a one-element array.
        let mut bytes = base();
        patch_main_entry(&mut bytes, TAG_BASENAMES, 1, 6);
        cases.push((
            "file list stored as a plain string",
            bytes,
            "present but unparsable",
        ));
        // Cut the last byte of the main store.
        let mut bytes = base();
        let intro = main_intro(&bytes);
        let nindex = read_u32(&bytes, intro + 8) as usize;
        let hsize = read_u32(&bytes, intro + 12) as usize;
        bytes.truncate(intro + 16 + nindex * 16 + hsize - 1);
        cases.push((
            "truncated main header store",
            bytes,
            "truncated RPM main header store",
        ));
        for (name, bytes, expected) in cases {
            let error = read_raw(&bytes).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{name}: {error}");
            assert!(
                error.to_string().contains(expected),
                "{name}: expected {expected:?}, got: {error}"
            );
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
    fn extract_applies_mode_only_change_to_identical_content() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir();
        let dest = dir.join("run.sh");
        std::fs::write(&dest, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o644)).unwrap();
        let files = vec![SourceFile {
            name: "run.sh".to_string(),
            content: b"#!/bin/sh\n".to_vec(),
            permissions: 0o755,
        }];
        let names = extract_source_files(&dir, &files, false).unwrap();
        assert_eq!(names, ["run.sh"]);
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o755
        );
        // And back: dropping the exec bit is a mode change too.
        let files = vec![SourceFile {
            permissions: 0o644,
            ..files.into_iter().next().unwrap()
        }];
        extract_source_files(&dir, &files, false).unwrap();
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[test]
    fn extract_creates_absent_files() {
        let dir = test_dir();
        let files = vec![
            SourceFile {
                name: "foo.spec".to_string(),
                content: b"Name: foo\n".to_vec(),
                permissions: 0o644,
            },
            SourceFile {
                name: "foo-1.0.tar.gz".to_string(),
                content: b"tarball".to_vec(),
                permissions: 0o644,
            },
        ];
        let names = extract_source_files(&dir, &files, false).unwrap();
        assert_eq!(names, ["foo.spec", "foo-1.0.tar.gz"]);
        assert_eq!(std::fs::read(dir.join("foo.spec")).unwrap(), b"Name: foo\n");
        assert_eq!(
            std::fs::read(dir.join("foo-1.0.tar.gz")).unwrap(),
            b"tarball"
        );
    }

    #[test]
    fn extract_overwrite_truncates_a_longer_existing_file() {
        let dir = test_dir();
        std::fs::write(dir.join("foo.spec"), b"old content, much longer").unwrap();
        let files = vec![SourceFile {
            name: "foo.spec".to_string(),
            content: b"new".to_vec(),
            permissions: 0o644,
        }];
        let names = extract_source_files(&dir, &files, true).unwrap();
        assert_eq!(names, ["foo.spec"]);
        assert_eq!(std::fs::read(dir.join("foo.spec")).unwrap(), b"new");
    }

    #[test]
    fn extract_refuses_a_directory_in_the_way() {
        for overwrite in [false, true] {
            let dir = test_dir();
            std::fs::create_dir(dir.join("foo.spec")).unwrap();
            let files = vec![SourceFile {
                name: "foo.spec".to_string(),
                content: b"new".to_vec(),
                permissions: 0o644,
            }];
            let err = extract_source_files(&dir, &files, overwrite).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
            assert!(dir.join("foo.spec").is_dir());
        }
    }

    #[test]
    fn appearing_destination_between_validation_and_creation_stays_intact() {
        // The destination was absent at validation, so creation
        // is exclusive: a file that appears in between refuses
        // and keeps its contents, with overwrite on or off and
        // whatever its contents are.
        for overwrite in [false, true] {
            for appearing in [&b"appearing"[..], b"new"] {
                let dir = test_dir();
                let files = vec![SourceFile {
                    name: "foo.spec".to_string(),
                    content: b"new".to_vec(),
                    permissions: 0o644,
                }];
                let existed = validate_destinations(&dir, &files, overwrite).unwrap();
                assert_eq!(existed, [false]);
                std::fs::write(dir.join("foo.spec"), appearing).unwrap();
                let err = write_source_files(&dir, &files, &existed, overwrite).unwrap_err();
                assert_eq!(err.kind(), ErrorKind::AlreadyExists, "{err}");
                assert_eq!(std::fs::read(dir.join("foo.spec")).unwrap(), appearing);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn swapped_destination_between_validation_and_write_is_refused() {
        // The destination existed as a regular file at
        // validation and was swapped for a symlink or a FIFO
        // before the write: the no-follow handle refuses both
        // before any read or truncate, and the symlink target
        // stays intact.
        for swap in ["symlink", "fifo"] {
            let dir = test_dir();
            let dest = dir.join("foo.spec");
            std::fs::write(&dest, b"old").unwrap();
            let victim = dir.join("victim");
            std::fs::write(&victim, b"victim content").unwrap();
            let files = vec![SourceFile {
                name: "foo.spec".to_string(),
                content: b"new".to_vec(),
                permissions: 0o644,
            }];
            let existed = validate_destinations(&dir, &files, true).unwrap();
            assert_eq!(existed, [true]);
            std::fs::remove_file(&dest).unwrap();
            if swap == "symlink" {
                std::os::unix::fs::symlink(&victim, &dest).unwrap();
            } else {
                let status = crate::env::command("mkfifo")
                    .arg(&dest)
                    .status()
                    .expect("mkfifo must be available to create the test FIFO");
                assert!(status.success(), "mkfifo must create the test FIFO");
            }
            let err = write_source_files(&dir, &files, &existed, true).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{swap}: {err}");
            assert_eq!(std::fs::read(&victim).unwrap(), b"victim content");
            assert!(!dest.symlink_metadata().unwrap().is_file());
        }
    }

    #[cfg(unix)]
    #[test]
    fn extract_read_only_identical_and_write_only_overwrite() {
        use std::os::unix::fs::PermissionsExt;
        // A read-only file with identical content takes the
        // SRPM permissions without a write open.
        let dir = test_dir();
        let dest = dir.join("run.sh");
        std::fs::write(&dest, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o444)).unwrap();
        let files = vec![SourceFile {
            name: "run.sh".to_string(),
            content: b"#!/bin/sh\n".to_vec(),
            permissions: 0o755,
        }];
        extract_source_files(&dir, &files, false).unwrap();
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o755
        );
        // A write-only file with different content replaces
        // under overwrite through the write handle.
        let dir = test_dir();
        let dest = dir.join("foo.spec");
        std::fs::write(&dest, b"old").unwrap();
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o200)).unwrap();
        let files = vec![SourceFile {
            name: "foo.spec".to_string(),
            content: b"new".to_vec(),
            permissions: 0o644,
        }];
        extract_source_files(&dir, &files, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
        assert_eq!(
            std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    #[cfg(unix)]
    #[test]
    fn extract_refuses_a_fifo_in_the_way() {
        // A FIFO destination must refuse before any read or
        // write open can block on it, with overwrite on or off.
        // If either path blocked, this test would hang rather
        // than fail — that is the signal.
        for overwrite in [false, true] {
            let dir = test_dir();
            let dest = dir.join("foo.spec");
            let status = crate::env::command("mkfifo")
                .arg(&dest)
                .status()
                .expect("mkfifo must be available to create the test FIFO");
            assert!(status.success(), "mkfifo must create the test FIFO");
            let files = vec![SourceFile {
                name: "foo.spec".to_string(),
                content: b"new".to_vec(),
                permissions: 0o644,
            }];
            let err = extract_source_files(&dir, &files, overwrite).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err}");
        }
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
