//! Shared low-level helpers the checks and geectl both need:
//! the bounded, symlink-safe file reads behind the snapshot
//! reader and geectl's credential files, the URL
//! credential-redaction graph and terminal-strip helpers the
//! findings render through (geectl's `url`/`debug` modules
//! re-export them), percent-decoding/encoding, and the md5
//! file digest. Doc-hidden seam items, not stable API.

use std::path::Path;

/// Open `path` for reading without blocking on unix: a FIFO at the
/// path has no writer, so a plain open would block until one arrives;
/// `O_NONBLOCK` makes the open return at once, and the caller then
/// refuses non-regular files before reading. For a regular file the
/// flag is a no-op for reads. On non-unix this is a plain open.
#[doc(hidden)]
pub fn open_file_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::File::open(path)
    }
}

/// Open `path` as a directory without blocking: `O_DIRECTORY` makes
/// the open itself refuse anything that is not a directory, so a
/// device at the path never runs its open handler and a FIFO never
/// blocks the open — the type is settled by the open, not by a
/// metadata check afterwards. Unix-only: the only caller opens the
/// snapshot root under `#[cfg(unix)]`; the Windows directory
/// identity goes through `windows_path_information` instead.
#[cfg(unix)]
#[doc(hidden)]
pub fn open_dir_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_DIRECTORY)
        .open(path)
}

/// The identity of the file or directory at `path` on Windows:
/// volume serial number, file index, and link count from
/// `GetFileInformationByHandle`. std exposes those only behind
/// the unstable `windows_by_handle` feature and the crate forbids
/// `unsafe`, so the safe `winapi-util` wrapper is the route — a
/// real identity, where the stable std metadata offers only
/// timestamps. `FILE_FLAG_BACKUP_SEMANTICS` is what lets the open
/// name a directory at all; it is harmless for a regular file.
/// The open asks for `FILE_READ_ATTRIBUTES` only, so a write-only
/// destination or a directory without list permission still
/// identifies. The open follows symlinks, like the metadata
/// checks the callers pair it with.
#[cfg(windows)]
#[doc(hidden)]
pub fn windows_path_information(path: &Path) -> std::io::Result<winapi_util::file::Information> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_READ_ATTRIBUTES (0x80), FILE_FLAG_BACKUP_SEMANTICS
    // (0x02000000).
    let file = std::fs::OpenOptions::new()
        .access_mode(0x80)
        .custom_flags(0x0200_0000)
        .open(path)?;
    winapi_util::file::information(&file)
}

/// Like [`windows_path_information`], but the open names the
/// reparse point itself (`FILE_FLAG_OPEN_REPARSE_POINT`), so a
/// symlink identifies as the link, not its target — the
/// identity a rename moves. A dangling link still opens.
#[cfg(windows)]
#[doc(hidden)]
pub fn windows_link_information(path: &Path) -> std::io::Result<winapi_util::file::Information> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_READ_ATTRIBUTES (0x80), FILE_FLAG_BACKUP_SEMANTICS
    // (0x02000000), FILE_FLAG_OPEN_REPARSE_POINT (0x00200000).
    let file = std::fs::OpenOptions::new()
        .access_mode(0x80)
        .custom_flags(0x0200_0000 | 0x0020_0000)
        .open(path)?;
    winapi_util::file::information(&file)
}

/// Open `path` for the guarded bounded read: non-blocking on unix
/// like [`open_file_nonblocking`], but without following a symlink
/// — `O_NOFOLLOW` on unix, `FILE_FLAG_OPEN_REPARSE_POINT` on
/// Windows — so the open itself refuses a link instead of opening
/// its target first. Other platforms open plainly, and the type
/// check in `read_bounded_file_opened` refuses a link where the
/// platform reports one. Plain config reads keep the shared opener: a
/// user config file is legitimately a symlink.
#[doc(hidden)]
pub fn open_file_nofollow_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT (0x00200000): open the link
        // itself, not its target; the type check in
        // `read_bounded_file_opened` refuses it.
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x0020_0000)
            .open(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        // No no-follow open on this platform: the plain open
        // stands, and the type check in `read_bounded_file_opened`
        // still refuses a link where the platform reports one.
        std::fs::File::open(path)
    }
}

/// Map a failed no-follow open of a symlink to an input refusal:
/// the kernel reports `ELOOP` for a link, and the callers pin
/// `InvalidInput` for a refused link.
#[cfg(unix)]
fn symlink_open_error(e: std::io::Error) -> std::io::Error {
    if e.raw_os_error() == Some(libc::ELOOP) {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path is a symlink")
    } else {
        e
    }
}

/// Whether `path` names a directory, from its own type
/// without opening it: a stat, so a FIFO at the path cannot block
/// the check. A vanished path reads as not-a-directory and the
/// caller's original error stands.
fn path_is_directory(path: &Path) -> bool {
    std::fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
}

/// Read a file in production, bounded and symlink-safe: the open
/// is non-blocking on unix, so a FIFO at the path cannot block the
/// open, and it does not follow a symlink — the open itself
/// refuses a link on unix, and on Windows it returns the link,
/// which the type check below refuses. The file the open returns
/// is the file the checks apply to — its fstat identity must match
/// the path's lstat identity (dev, ino) on unix, so a path swapped
/// after the open is refused rather than silently read — and a
/// non-regular file (a device, a pipe, a directory) is refused
/// before any read, so reading it can neither block nor return
/// unbounded data. The size check is enforced while reading
/// (`take(max_bytes + 1)`), so a file that grows between the open
/// and the read is still capped; a file over the cap fails instead
/// of truncating silently. The cap arithmetic is checked: a
/// `max_bytes` too large to add one to is refused instead of
/// wrapping to an empty read. A file that vanishes between the
/// directory listing and the open fails with `NotFound`: the caller
/// decides what a missing file means — nothing here reads as an
/// empty file. A dangling symlink is a broken link, not a missing
/// file, so it is refused as invalid input. The mode is the opened
/// file's unix mode (`None` off unix); the bytes are returned
/// undecoded, so the caller decodes them.
#[doc(hidden)]
pub fn read_bounded_file_production(
    path: &Path,
    max_bytes: usize,
) -> std::io::Result<(Option<u32>, Vec<u8>)> {
    // Non-blocking on unix, so a FIFO at the path cannot block the
    // open; the regular-file check below refuses it before any read.
    let file = match open_file_nofollow_nonblocking(path) {
        Ok(file) => file,
        Err(e) => {
            // A directory is never a readable content file: on
            // Windows the open itself fails with access denied
            // before the non-regular check below can run, so a
            // directory named `*.spec` would surface as a
            // permission error instead of an input refusal. Name
            // it here, from the path's own type (a stat, not an
            // open, so it cannot block), and the callers classify
            // it correctly.
            if path_is_directory(path) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "path is a directory",
                ));
            }
            #[cfg(unix)]
            return Err(symlink_open_error(e));
            #[cfg(not(unix))]
            return Err(e);
        }
    };
    let meta = file.metadata()?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::MetadataExt;
        let link = std::fs::symlink_metadata(path)?;
        if (link.dev(), link.ino()) != (meta.dev(), meta.ino()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path does not name the file that was opened (symlink or swapped path)",
            ));
        }
        Some(meta.mode())
    };
    #[cfg(not(unix))]
    let mode = None;
    read_bounded_file_opened(file, meta, mode, max_bytes)
}

/// Read an already-open file, bounded: the opened file's own
/// checks — it must be a regular file and not a symlink — then the
/// capped read. The symlink check is what refuses a link opened
/// with `FILE_FLAG_OPEN_REPARSE_POINT` on Windows; on unix the
/// no-follow open already refused it.
fn read_bounded_file_opened(
    file: std::fs::File,
    meta: std::fs::Metadata,
    mode: Option<u32>,
    max_bytes: usize,
) -> std::io::Result<(Option<u32>, Vec<u8>)> {
    use std::io::Read;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path is a symlink",
        ));
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let limit = max_bytes.checked_add(1).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "max_bytes too large to bound safely",
        )
    })?;
    let mut contents = Vec::new();
    file.take(limit as u64).read_to_end(&mut contents)?;
    if contents.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("file exceeds {max_bytes} bytes"),
        ));
    }
    Ok((mode, contents))
}

/// Read a file from a directory already opened as a handle, bound
/// to that directory: on Linux the entry is opened through
/// `/proc/self/fd/<dirfd>/<name>`, so the kernel resolves the name
/// against the opened directory itself — replacing the enclosing
/// directory between the listing and the read cannot redirect the
/// read to a different file than the one listed. Other platforms
/// have no handle-relative open in safe code (the crate forbids
/// `unsafe`, so `openat` is unavailable) and open by path instead
/// (see [`read_bounded_file_production`]): the no-follow open and
/// the type check still refuse links there.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn read_bounded_file_at(
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    max_bytes: usize,
) -> std::io::Result<(Option<u32>, Vec<u8>)> {
    use std::os::unix::io::AsRawFd;
    let path = std::path::PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name);
    let file = match open_file_nofollow_nonblocking(&path) {
        Ok(file) => file,
        Err(e) => return Err(symlink_open_error(e)),
    };
    let meta = file.metadata()?;
    let mode = {
        use std::os::unix::fs::MetadataExt;
        Some(meta.mode())
    };
    read_bounded_file_opened(file, meta, mode, max_bytes)
}

/// Decode `%XX` sequences in a branch value (the fragment or the
/// `trackingbranch` value may carry an encoded branch name). A
/// malformed sequence is left as-is rather than failing the whole
/// parse — the branch is validated again by the server.
#[doc(hidden)]
pub fn percent_decode(value: &str) -> String {
    percent_encoding::percent_decode_str(value)
        .decode_utf8_lossy()
        .into_owned()
}
