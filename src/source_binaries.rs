//! Prebuilt binaries in a package's sources.
//!
//! The skill's `source-binaries.py`, as geectl behaviour: every
//! file of a package checkout is judged — executables, shared
//! and static libraries, native addons, Windows COFF objects,
//! wasm, Java and Dalvik bytecode and RPMs — inside archives
//! (tar, gzip, xz, zstd, bzip2, zip, cpio) and one level into
//! nested ones, without extracting anything. A hit is allowed
//! only when a spec comment names it:
//!
//! `# Source-Binary-Exception: <glob> -- <kind>: <why>`
//!
//! with `<kind>` one of `bootstrap`, `firmware`, `test-data`,
//! `other-platform`. With `--rpms`, a payload file of a built
//! RPM that is, or carries verbatim, a prebuilt binary from the
//! sources is SHIPPED, red whatever its exception says, firmware
//! alone excepted. A file that cannot be read completely is
//! UNKNOWN, never clean. `commit` runs this gate on the staged
//! files, before anything is filed; `check source-binaries`
//! runs the same scan on a directory.

use crate::deflate::{crc32, gunzip, inflate, DECOMPRESSED_CAP};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Bump when detection changes, so a cached result is rescanned
/// (the skill's script caches by this version; geectl keeps no
/// cache, but the version names the detection set).
pub const VERSION: u32 = 11;

/// A file's first bytes, the most any detector reads to judge it.
const HEAD: usize = 4096;
/// The shortest hit whose bytes are searched for inside a payload.
const PRINT: usize = 1024;
/// How much of a hit its fingerprint is chosen from.
const FP_CAP: usize = 8 << 20;
/// A code range this short is a fingerprint whole (a small
/// helper's `.text`).
const MIN_CODE: usize = 256;
/// A zip end record and the longest comment after it.
const TAIL: usize = 22 + 0xFFFF;
/// A nested zip over this size is not scanned.
const NESTED_ZIP_CAP: usize = 256 << 20;
/// Hits and unknowns listed before the count lines.
const SHOW: usize = 20;

const LFS: &[u8] = b"version https://git-lfs.github.com/spec/v1";
const FIX: &str = "a binary the package ships, embeds, loads or links is never an exception: build it from source or unbundle it (BuildRequires the system package); a file for another OS or CPU that the build does not use is declared other-platform, not stripped";

/// What a build links, not runs.
const LINKABLE: [&str; 3] = ["ar archive", "ELF object", "COFF object"];
/// Bytes that run on any platform: other-platform holds for them
/// by path alone.
const NEUTRAL: [&str; 2] = ["Java class", "Dalvik dex"];

const BOOTSTRAP_WORDS: usize = 8;
const OTHER_WORDS: usize = 3;

/// A prebuilt binary found by the scan: its path (a file, or
/// `FILE:MEMBER` / `FILE:MEMBER!INNER` inside archives), its
/// kind, its sha256, a fingerprint of its own code, and the
/// other platform its bytes show, or empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub path: String,
    pub kind: String,
    pub sha256: String,
    pub fingerprint: String,
    pub platform: String,
}

/// One scan's findings: hits, files that could not be read
/// completely, archive members judged, and whether an UNKNOWN
/// was this host's doing (a missing decompressor).
#[derive(Debug, Default)]
pub struct Scan {
    pub hits: Vec<Hit>,
    pub unknown: Vec<(String, String)>,
    pub members: usize,
    pub host: bool,
}

impl Scan {
    fn new() -> Self {
        Scan::default()
    }
}

/// The external tools the scan shells out to: the decompressors
/// no pure-Rust decoder covers, and `rpm2cpio` for the shipped
/// check. A missing tool reports the archive unread, never
/// clean.
#[derive(Debug, Default, Clone)]
pub struct ExternalTools {
    pub xz: Option<PathBuf>,
    pub zstd: Option<PathBuf>,
    pub bzip2: Option<PathBuf>,
    pub rpm2cpio: Option<PathBuf>,
}

impl ExternalTools {
    /// Each tool as found on `PATH`, or absent when not there.
    pub fn from_path() -> Self {
        ExternalTools {
            xz: find_on_path("xz"),
            zstd: find_on_path("zstd"),
            bzip2: find_on_path("bzip2"),
            rpm2cpio: find_on_path("rpm2cpio"),
        }
    }

    /// No tool anywhere: every compressed archive and every RPM
    /// dir reads as UNKNOWN.
    pub fn none() -> Self {
        ExternalTools::default()
    }
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = candidate.with_extension("exe");
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(bytes))
}

// Strict readers: None when the bytes are not there (the
// script's struct.error, which reads as "does not parse").
fn u16le(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn u32le(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn u64le(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

fn u16be(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn u32be(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn u64be(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

// Lenient readers: the value of the bytes that are there, zero
// when none are (the script's int.from_bytes on a short slice).
fn int_le(b: &[u8], off: usize, n: usize) -> u64 {
    let mut value = 0u64;
    for (i, &byte) in b.iter().skip(off).take(n).enumerate() {
        value |= (byte as u64) << (8 * i);
    }
    value
}

fn int_be(b: &[u8], off: usize, n: usize) -> u64 {
    let mut value = 0u64;
    for &byte in b.iter().skip(off).take(n) {
        value = (value << 8) | byte as u64;
    }
    value
}

/// What prebuilt binary `head` (a file's first bytes) is, or
/// None.
pub fn kind(head: &[u8], name: &str) -> Option<&'static str> {
    if head.starts_with(b"\x7fELF") {
        let big = head.get(5) == Some(&2);
        let etype = if big {
            int_be(head, 16, 2)
        } else {
            int_le(head, 16, 2)
        };
        // A relocatable object (ET_REL) is what a static
        // library holds.
        return Some(if etype == 1 { "ELF object" } else { "ELF" });
    }
    if head.starts_with(b"MZ") {
        if head.len() >= 64 {
            let off = int_le(head, 60, 4) as usize;
            if off.checked_add(4).is_some_and(|end| end <= head.len())
                && &head[off..off + 4] == b"PE\0\0"
            {
                return Some("PE");
            }
        }
        let lower = name.to_lowercase();
        if lower.ends_with(".exe")
            || lower.ends_with(".dll")
            || lower.ends_with(".sys")
            || lower.ends_with(".efi")
        {
            return Some("PE");
        }
        return None;
    }
    let m = head.get(..4).unwrap_or(head);
    const MACHO_THIN: [&[u8]; 4] = [
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
    ];
    if MACHO_THIN.contains(&m) {
        return Some("Mach-O");
    }
    const FAT: [&[u8]; 2] = [b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"];
    if FAT.contains(&m) && head.len() >= 8 {
        // A fat Mach-O counts its slices here; a class file
        // its version (major >= 45).
        return Some(if int_be(head, 4, 4) < 45 {
            "Mach-O"
        } else {
            "Java class"
        });
    }
    if head.starts_with(b"!<arch>\n") || head.starts_with(b"!<thin>\n") {
        return Some("ar archive");
    }
    if m == b"\0asm" {
        return Some("wasm");
    }
    if m == b"\xed\xab\xee\xdb" {
        return Some("RPM");
    }
    if m == b"dex\n"
        && head
            .get(4..7)
            .is_some_and(|v| v.iter().all(|b| b.is_ascii_digit()))
        && head.get(7) == Some(&0)
    {
        return Some("Dalvik dex");
    }
    if coff(head) {
        return Some("COFF object");
    }
    None
}

/// Whether `head` starts a Windows COFF object file. COFF has
/// no magic, so it takes a known machine, a sane section count,
/// no optional header (an image has one, and is a PE behind MZ
/// anyway) and section names that are names: ring's pregenerated
/// `*.o` and aws-lc-sys's prebuilt `*.obj` are this.
fn coff(head: &[u8]) -> bool {
    if head.len() < 60 {
        return false;
    }
    let (Some(machine), Some(nsec)) = (u16le(head, 0), u16le(head, 2)) else {
        return false;
    };
    if machine == 0 && nsec == 0xFFFF {
        // An anonymous object header: the bigobj form says what
        // it is by its ClassID.
        let (Some(version), Some(machine)) = (u16le(head, 4), u16le(head, 6)) else {
            return false;
        };
        const BIGOBJ_CLASS: [u8; 16] = [
            0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4,
            0xdc, 0xb8,
        ];
        return version >= 2
            && COFF_MACHINES.contains(&machine)
            && head.get(12..28) == Some(BIGOBJ_CLASS.as_slice());
    }
    if !COFF_MACHINES.contains(&machine) || !(1..=96).contains(&nsec) {
        return false;
    }
    let (Some(symptr), Some(nsym), Some(opt)) = (u32le(head, 8), u32le(head, 12), u16le(head, 16))
    else {
        return false;
    };
    if opt != 0 || (nsym != 0 && (symptr as usize) < 20 + 40 * nsec as usize) {
        return false;
    }
    let count = (nsec as usize).min((head.len() - 20) / 40);
    (0..count).all(|i| section_name(&head[20 + 40 * i..28 + 40 * i]))
}

/// i386, x86-64, arm64, ARMv7 Thumb-2, arm64ec: the machines a
/// Windows object targets.
const COFF_MACHINES: [u16; 5] = [0x014C, 0x8664, 0xAA64, 0x01C4, 0xA641];

/// A COFF section name: `.text`, `.debug$S`, or `/4` for a long
/// one, NUL-padded.
fn section_name(raw: &[u8]) -> bool {
    let Some((&first, rest)) = raw.split_first() else {
        return false;
    };
    if first != b'.' && first != b'/' {
        return false;
    }
    let mut nulled = false;
    for &byte in rest {
        if byte == 0 {
            nulled = true;
        } else if nulled || !(0x21..=0x7E).contains(&byte) {
            return false;
        }
    }
    true
}

/// The container format `head` starts, or None.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Container {
    Compressed,
    Zip,
    Cpio,
    Tar,
}

fn archive(head: &[u8]) -> Option<Container> {
    const COMPRESSED: [&[u8]; 4] = [b"\x1f\x8b", b"\xfd7zXZ\x00", b"(\xb5/\xfd", b"BZh"];
    if COMPRESSED.iter().any(|magic| head.starts_with(magic)) {
        return Some(Container::Compressed);
    }
    if head.starts_with(b"PK\x03\x04") {
        return Some(Container::Zip);
    }
    if head.starts_with(b"070701") || head.starts_with(b"070702") {
        return Some(Container::Cpio);
    }
    if head.len() >= 262 && &head[257..262] == b"ustar" {
        return Some(Container::Tar);
    }
    None
}

/// The words of `text`: maximal runs of word characters
/// (alphanumeric or `_`), lowercased — the script's `\w+`.
fn why_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    for c in text.chars() {
        if c.is_alphanumeric() || c == '_' {
            current.push(c.to_ascii_lowercase());
        } else if !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// Whether `needle` occurs in `haystack` (lowercased) bounded
/// by non-word characters on both sides: the script's `\b`.
fn substring_bounded(haystack: &str, needle: &str) -> bool {
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0;
    while let Some(at) = haystack[start..].find(needle) {
        let at = start + at;
        let before = at == 0 || !is_word(haystack.as_bytes()[at - 1]);
        let after =
            at + needle.len() >= haystack.len() || !is_word(haystack.as_bytes()[at + needle.len()]);
        if before && after {
            return true;
        }
        start = at + 1;
    }
    false
}

/// Whether `why` names a platform, for an other-platform line:
/// the platform words, with `mingw`/`wasm`/`sparc`/`mips` as
/// prefixes and `*bsd` as a suffix, and the hyphenated names
/// (`mach-o`, `hp-ux`, `pa-risc`, `ia-64`) as bounded phrases.
fn platform_mentioned(why: &str) -> bool {
    const EXACT: [&str; 23] = [
        "windows",
        "win32",
        "win64",
        "wince",
        "uwp",
        "msvc",
        "macos",
        "osx",
        "darwin",
        "apple",
        "ios",
        "android",
        "webassembly",
        "solaris",
        "illumos",
        "aix",
        "irix",
        "m68k",
        "alpha",
        "hppa",
        "superh",
        "itanium",
        "ia64",
    ];
    for word in why_words(why) {
        if EXACT.contains(&word.as_str()) {
            return true;
        }
        if ["mingw", "wasm", "sparc", "mips"]
            .iter()
            .any(|p| word.starts_with(p))
        {
            return true;
        }
        if word.ends_with("bsd") {
            return true;
        }
    }
    let lower = why.to_lowercase();
    ["mach-o", "hp-ux", "pa-risc", "ia-64"]
        .iter()
        .any(|name| substring_bounded(&lower, name))
}

/// Whether `why` names the platform `name` (Android, iOS,
/// macOS, Windows), for a neutral hit's path.
fn platform_why(name: &str, why: &str) -> bool {
    let words = why_words(why);
    match name {
        "Android" => words.iter().any(|w| w == "android"),
        "iOS" => words.iter().any(|w| w == "ios"),
        "macOS" => {
            words
                .iter()
                .any(|w| matches!(w.as_str(), "macos" | "osx" | "darwin" | "apple"))
                || substring_bounded(&why.to_lowercase(), "os x")
        }
        "Windows" => words
            .iter()
            .any(|w| matches!(w.as_str(), "windows" | "win32" | "win64" | "wince" | "uwp")),
        _ => false,
    }
}

/// The platform a hit of a kind its bytes cannot place (the
/// neutral kinds) is for by its path, as an other-platform line
/// with this why claims: a Gradle wrapper's jar, or a directory
/// of its archive member's path named for the platform the why
/// names; "" otherwise, and for a path with a `..` segment.
fn by_path(path: &str, k: &str, why: &str) -> String {
    if !NEUTRAL.iter().any(|n| k.starts_with(n)) || path.split(['/', ':', '!']).any(|p| p == "..") {
        // A `..` segment could name a directory it leaves.
        return String::new();
    }
    if gradle_wrapper(path) {
        return "a Gradle wrapper (by path)".to_string();
    }
    let outer = path.split('!').next().unwrap_or("");
    let after_colon = match outer.split_once(':') {
        Some((_, rest)) => rest,
        None => return String::new(),
    };
    let parts: Vec<&str> = after_colon.split('/').collect();
    for part in &parts[..parts.len().saturating_sub(1)] {
        if let Some(name) = platform_dir(part) {
            if platform_why(name, why) {
                return format!("{name} (by path)");
            }
        }
    }
    String::new()
}

fn gradle_wrapper(path: &str) -> bool {
    let needle = "gradle/wrapper/gradle-wrapper.jar!";
    let mut start = 0;
    while let Some(at) = path[start..].find(needle) {
        let at = start + at;
        if at == 0 || path.as_bytes()[at - 1] == b':' || path.as_bytes()[at - 1] == b'/' {
            return true;
        }
        start = at + 1;
    }
    false
}

fn platform_dir(part: &str) -> Option<&'static str> {
    Some(match part.to_lowercase().as_str() {
        "android" => "Android",
        "ios" => "iOS",
        "macos" | "osx" | "darwin" => "macOS",
        "windows" | "win32" | "win64" | "wince" | "uwp" => "Windows",
        _ => return None,
    })
}

/// The other OS or CPU the prebuilt `b` of kind `k` is for, read
/// from its bytes; None when it may be for one openSUSE builds,
/// or cannot be told (an ar archive or a fat Mach-O: the
/// streaming platform functions).
fn platform(b: &[u8], k: &str) -> Option<&'static str> {
    if k.starts_with("COFF object") {
        return Some("Windows");
    }
    if k.starts_with("Mach-O") {
        const MACHO_THIN: [&[u8]; 4] = [
            b"\xfe\xed\xfa\xce",
            b"\xfe\xed\xfa\xcf",
            b"\xce\xfa\xed\xfe",
            b"\xcf\xfa\xed\xfe",
        ];
        return if MACHO_THIN.contains(&b.get(..4).unwrap_or(b)) {
            Some("Apple")
        } else {
            None
        };
    }
    if k.starts_with("wasm") {
        return wasm_platform(b);
    }
    if k.starts_with("PE") {
        return pe_platform(b);
    }
    if k.starts_with("ELF") {
        return elf_platform(b);
    }
    None
}

/// How many bytes of the file `b` starts the format accounts for
/// (headers, sections, symbol and string tables, signatures),
/// or None when the fields that say so lie past `b` or do not
/// parse. Saturating arithmetic stands in for the script's
/// unbounded integers: an overflowing extent is huge, so a file
/// whose last nonzero byte lies within it still holds.
fn extent(b: &[u8], k: &str) -> Option<usize> {
    if k.starts_with("COFF object") {
        return coff_extent(b);
    }
    if k.starts_with("PE") {
        return pe_extent(b);
    }
    if k.starts_with("Mach-O") {
        return macho_extent(b);
    }
    if k.starts_with("ELF") {
        return elf_extent(b);
    }
    if k.starts_with("wasm") {
        return Some(b.len()); // wasm_platform() parsed its sections to the end of b
    }
    None
}

/// extent() of a COFF object or PE image whose `nsec` section
/// headers start at `at`, past `ext`: their raw data,
/// relocations and line numbers, then the symbol table and the
/// string table after it.
fn sections_extent(
    b: &[u8],
    at: usize,
    nsec: usize,
    symptr: u64,
    nsym: u64,
    symsize: usize,
    mut ext: usize,
) -> Option<usize> {
    if at.saturating_add(40usize.saturating_mul(nsec)) > b.len() {
        return None;
    }
    for i in 0..nsec {
        let base = at + 40 * i + 16;
        let raw = u32le(b, base)?;
        let ptr = u32le(b, base + 4)?;
        let rel = u32le(b, base + 8)?;
        let line = u32le(b, base + 12)?;
        let mut nrel = u16le(b, base + 16)? as u64;
        let nline = u16le(b, base + 18)? as u64;
        let flags = u32le(b, base + 20)?;
        if flags & 0x01000000 != 0 && nrel == 0xFFFF {
            // IMAGE_SCN_LNK_NRELOC_OVFL
            nrel = if (rel as usize).saturating_add(4) <= b.len() {
                u32le(b, rel as usize).unwrap_or(0) as u64
            } else {
                0
            };
            if nrel == 0 {
                return None;
            }
        }
        ext = ext
            .max(if ptr != 0 {
                (ptr as usize).saturating_add(raw as usize)
            } else {
                0
            })
            .max((rel as usize).saturating_add(10usize.saturating_mul(nrel as usize)))
            .max((line as usize).saturating_add(6usize.saturating_mul(nline as usize)));
    }
    if symptr != 0 {
        let strings = (symptr as usize).saturating_add(symsize.saturating_mul(nsym as usize));
        let size = b.get(strings..strings.saturating_add(4));
        ext = ext.max(match size {
            Some(s) if s.len() == 4 => {
                strings.saturating_add((u32le(s, 0).unwrap_or(0) as usize).max(4))
            }
            _ => strings,
        });
    }
    Some(ext)
}

fn coff_extent(b: &[u8]) -> Option<usize> {
    let machine = u16le(b, 0)?;
    let nsec = u16le(b, 2)? as usize;
    if machine == 0 && nsec == 0xFFFF {
        // bigobj
        let nsec = u32le(b, 44)? as usize;
        let symptr = u32le(b, 48)? as u64;
        let nsym = u32le(b, 52)? as u64;
        return sections_extent(
            b,
            56,
            nsec,
            symptr,
            nsym,
            20,
            56usize.saturating_add(40 * nsec),
        );
    }
    let symptr = u32le(b, 8)? as u64;
    let nsym = u32le(b, 12)? as u64;
    let opt = u16le(b, 16)? as usize;
    sections_extent(
        b,
        20 + opt,
        nsec,
        symptr,
        nsym,
        18,
        20usize.saturating_add(opt).saturating_add(40 * nsec),
    )
}

fn pe_extent(b: &[u8]) -> Option<usize> {
    let off = int_le(b, 60, 4) as usize;
    let nsec = u16le(b, off + 6)? as usize;
    let symptr = u32le(b, off + 12)? as u64;
    let nsym = u32le(b, off + 16)? as u64;
    let opt_size = u16le(b, off + 20)? as usize;
    let opt = off + 24;
    let dirs = opt + if int_le(b, opt, 2) == 0x10B { 96 } else { 112 };
    let mut ext = (int_le(b, opt + 60, 4) as usize)
        .max(opt.saturating_add(opt_size).saturating_add(40 * nsec));
    if int_le(b, dirs.saturating_sub(4), 4) > 4 {
        // the certificate table's address is a file offset: a signature
        let cert = u32le(b, dirs + 32)?;
        let size = u32le(b, dirs + 36)?;
        ext = ext.max(if cert != 0 {
            (cert as usize).saturating_add(size as usize)
        } else {
            0
        });
    }
    sections_extent(b, opt + opt_size, nsec, symptr, nsym, 18, ext)
}

// load commands with (offset, size) pairs of file data, and where the pairs sit
const MACHO_DATA: &[(u32, usize, usize)] = &[
    (0x22, 8, 5), // LC_DYLD_INFO: rebase, bind, weak, lazy, export
    (0x80000022, 8, 5),
    (0x1D, 8, 1), // LC_CODE_SIGNATURE and the other linkedit_data_command ones
    (0x1E, 8, 1),
    (0x26, 8, 1),
    (0x29, 8, 1),
    (0x2B, 8, 1),
    (0x2E, 8, 1),
    (0x36, 8, 1),
    (0x80000033, 8, 1),
    (0x80000034, 8, 1),
];

fn macho_extent(b: &[u8]) -> Option<usize> {
    let little = b.get(..4) == Some(b"\xce\xfa\xed\xfe".as_slice())
        || b.get(..4) == Some(b"\xcf\xfa\xed\xfe".as_slice());
    let wide = b.get(..4) == Some(b"\xfe\xed\xfa\xcf".as_slice())
        || b.get(..4) == Some(b"\xcf\xfa\xed\xfe".as_slice());
    let u32 = |b: &[u8], off: usize| -> Option<u32> {
        if little {
            u32le(b, off)
        } else {
            u32be(b, off)
        }
    };
    let ncmds = u32(b, 16)? as usize;
    let cmds = u32(b, 20)? as usize;
    let at: usize = if wide { 32 } else { 28 };
    if at.saturating_add(cmds) > b.len() || ncmds > cmds / 8 {
        return None;
    }
    let mut ext = at + cmds;
    let mut o = at;
    for _ in 0..ncmds {
        let cmd = u32(b, o)?;
        let size = u32(b, o + 4)? as usize;
        if size < 8 || o.saturating_add(size) > at + cmds {
            return None;
        }
        if cmd == 0x1 || cmd == 0x19 {
            // LC_SEGMENT, LC_SEGMENT_64 and their sections
            let (fileoff, filesize) = if wide {
                (
                    if little {
                        u64le(b, o + 40)
                    } else {
                        u64be(b, o + 40)
                    }? as usize,
                    if little {
                        u64le(b, o + 48)
                    } else {
                        u64be(b, o + 48)
                    }? as usize,
                )
            } else {
                (u32(b, o + 32)? as usize, u32(b, o + 36)? as usize)
            };
            let nsects = u32(b, o + if wide { 64 } else { 48 })? as usize;
            ext = ext.max(fileoff.saturating_add(filesize));
            for i in 0..nsects {
                let sec = o + if wide { 72 } else { 56 } + i * if wide { 80 } else { 68 };
                let (sz, off, rel, nrel, flags) = if wide {
                    (
                        if little {
                            u64le(b, sec + 40)
                        } else {
                            u64be(b, sec + 40)
                        }? as usize,
                        u32(b, sec + 48)? as usize,
                        u32(b, sec + 56)? as usize,
                        u32(b, sec + 60)? as usize,
                        u32(b, sec + 64)?,
                    )
                } else {
                    (
                        u32(b, sec + 36)? as usize,
                        u32(b, sec + 40)? as usize,
                        u32(b, sec + 48)? as usize,
                        u32(b, sec + 52)? as usize,
                        u32(b, sec + 56)?,
                    )
                };
                if flags & 0xFF != 0x1 && flags & 0xFF != 0xC && flags & 0xFF != 0x12 {
                    // zerofill holds no file data
                    ext = ext.max(if off != 0 { off.saturating_add(sz) } else { 0 });
                }
                ext = ext.max(rel.saturating_add(8usize.saturating_mul(nrel)));
            }
        } else if cmd == 0x2 {
            let symoff = u32(b, o + 8)? as usize;
            let nsyms = u32(b, o + 12)? as usize;
            let stroff = u32(b, o + 16)? as usize;
            let strsize = u32(b, o + 20)? as usize;
            ext = ext
                .max(symoff.saturating_add(nsyms.saturating_mul(if wide { 16 } else { 12 })))
                .max(stroff.saturating_add(strsize));
        } else if cmd == 0xB {
            let mut f = [0u32; 18];
            for (i, v) in f.iter_mut().enumerate() {
                *v = u32(b, o + 8 + 4 * i)?;
            }
            let entries: [(usize, usize); 6] = [
                (6, 8),
                (8, if wide { 56 } else { 52 }),
                (10, 4),
                (12, 4),
                (14, 8),
                (16, 8),
            ];
            for (i, n) in entries {
                ext =
                    ext.max((f[i] as usize).saturating_add((f[i + 1] as usize).saturating_mul(n)));
            }
        } else if cmd == 0x31 {
            // LC_NOTE
            let off = if little {
                u64le(b, o + 24)
            } else {
                u64be(b, o + 24)
            }? as usize;
            let sz = if little {
                u64le(b, o + 32)
            } else {
                u64be(b, o + 32)
            }? as usize;
            ext = ext.max(off.saturating_add(sz));
        } else if let Some((_, first, pairs)) = MACHO_DATA.iter().find(|(c, _, _)| *c == cmd) {
            let mut f = Vec::new();
            for i in 0..2 * *pairs {
                f.push(u32(b, o + *first + 4 * i)? as usize);
            }
            for i in (0..2 * *pairs).step_by(2) {
                ext = ext.max(f[i].saturating_add(f[i + 1]));
            }
        }
        o += size;
    }
    Some(ext)
}

fn elf_extent(b: &[u8]) -> Option<usize> {
    let little = b.get(5) == Some(&1);
    let wide = b.get(4) == Some(&2);
    let u16 = |b: &[u8], off: usize| -> Option<u16> {
        if little {
            u16le(b, off)
        } else {
            u16be(b, off)
        }
    };
    let u32 = |b: &[u8], off: usize| -> Option<u32> {
        if little {
            u32le(b, off)
        } else {
            u32be(b, off)
        }
    };
    let u64 = |b: &[u8], off: usize| -> Option<u64> {
        if little {
            u64le(b, off)
        } else {
            u64be(b, off)
        }
    };
    let (phoff, shoff) = if wide {
        (u64(b, 0x20)? as usize, u64(b, 0x28)? as usize)
    } else {
        (u32(b, 0x1C)? as usize, u32(b, 0x20)? as usize)
    };
    let (ehsize, phsz, phn, shsz, shn) = if wide {
        (
            u16(b, 0x34)? as usize,
            u16(b, 0x36)? as usize,
            u16(b, 0x38)? as usize,
            u16(b, 0x3A)? as usize,
            u16(b, 0x3C)? as usize,
        )
    } else {
        (
            u16(b, 0x28)? as usize,
            u16(b, 0x2A)? as usize,
            u16(b, 0x2C)? as usize,
            u16(b, 0x2E)? as usize,
            u16(b, 0x30)? as usize,
        )
    };
    let mut ext = ehsize
        .max(if wide { 64 } else { 52 })
        .max(phoff.saturating_add(phsz.saturating_mul(phn)))
        .max(shoff.saturating_add(shsz.saturating_mul(shn)));
    if phoff.saturating_add(phsz.saturating_mul(phn)) > b.len()
        || shoff.saturating_add(shsz.saturating_mul(shn)) > b.len()
    {
        return None;
    }
    for i in 0..phn {
        let o = phoff + i * phsz;
        let (off, filesz) = if wide {
            (u64(b, o + 8)? as usize, u64(b, o + 32)? as usize)
        } else {
            (u32(b, o + 4)? as usize, u32(b, o + 16)? as usize)
        };
        ext = ext.max(off.saturating_add(filesz));
    }
    for i in 0..shn {
        let o = shoff + i * shsz;
        let (typ, off, size) = if wide {
            (
                u32(b, o + 4)?,
                u64(b, o + 24)? as usize,
                u64(b, o + 32)? as usize,
            )
        } else {
            (
                u32(b, o + 4)?,
                u32(b, o + 16)? as usize,
                u32(b, o + 20)? as usize,
            )
        };
        ext = ext.max(if typ != 8 {
            off.saturating_add(size)
        } else {
            0
        }); // SHT_NOBITS holds no file data
    }
    Some(ext)
}

/// The unsigned LEB128 number at `b[i]` and the offset past it;
/// (None, i) when none terminates within 10 bytes, or `i` is past the end.
fn leb(b: &[u8], i: usize) -> (Option<u64>, usize) {
    if i >= b.len() {
        return (None, i);
    }
    // a u64 LEB128 is at most 10 bytes, and the 10th byte may
    // only hold one bit: accumulate wider and refuse a value
    // that does not fit, as Python's unbounded integer does
    // when its size check then rejects it
    let mut n: u128 = 0;
    for (k, &byte) in b[i..(i + 10).min(b.len())].iter().enumerate() {
        n |= ((byte & 0x7F) as u128) << (7 * k);
        if byte < 0x80 {
            return (u64::try_from(n).ok(), i + k + 1);
        }
    }
    (None, i)
}

/// wasm for a relocatable wasm object: its sections parse to
/// the end, one is the "linking" custom section wasm-ld reads,
/// and it imports env.__linear_memory as every object does;
/// None for a module, which node or wasmtime run, or anything
/// else.
fn wasm_platform(b: &[u8]) -> Option<&'static str> {
    if b.get(4..8) != Some(b"\x01\0\0\0".as_slice()) {
        return None;
    }
    let mut pos = 8;
    let mut linking = false;
    let mut memory = false;
    while pos < b.len() {
        let (size, start) = leb(b, pos + 1);
        let size = size? as usize;
        if b[pos] > 13 || start.saturating_add(size) > b.len() {
            return None;
        }
        if b[pos] == 0 {
            let (n, name) = leb(b, start);
            linking |=
                n.is_some_and(|n| b.get(name..name + n as usize) == Some(b"linking".as_slice()));
        } else if b[pos] == 2 {
            memory = linear_memory(&b[start..start + size]);
        }
        pos = start + size;
    }
    if linking && memory {
        Some("wasm")
    } else {
        None
    }
}

/// Whether the wasm import section `s` imports
/// env.__linear_memory as a memory.
fn linear_memory(s: &[u8]) -> bool {
    let (count, mut i) = leb(s, 0);
    for _ in 0..count.unwrap_or(0) {
        let mut names: Vec<&[u8]> = Vec::new();
        for _ in 0..2 {
            let (n, ni) = leb(s, i);
            let Some(n) = n else {
                return false;
            };
            i = ni;
            names.push(s.get(i..i + n as usize).unwrap_or(&[]));
            i += n as usize;
        }
        if i >= s.len() {
            return false;
        }
        let what = s[i];
        i += 1;
        if what == 2 && names == [b"env".as_slice(), b"__linear_memory".as_slice()] {
            return true;
        }
        // step over the import's type: a function, table, memory, global or tag
        if what == 0 || what == 4 {
            i = leb(s, i + usize::from(what == 4)).1;
        } else if what == 1 || what == 2 {
            i += usize::from(what == 1);
            let flags = s.get(i).copied().unwrap_or(0);
            i = leb(s, i + 1).1;
            if flags & 1 != 0 {
                i = leb(s, i).1;
            }
        } else if what == 3 {
            i += 2;
        } else {
            return false;
        }
    }
    false
}

/// Windows for a Windows program or library; None for an EFI
/// image (openSUSE builds and boots those), a .NET assembly
/// (mono and dotnet run it on Linux) or a header that does not
/// parse.
fn pe_platform(b: &[u8]) -> Option<&'static str> {
    let off = if b.len() >= 64 {
        int_le(b, 60, 4) as usize
    } else {
        return None;
    };
    if b.get(off..off + 4) != Some(b"PE\0\0".as_slice()) {
        return None;
    }
    let opt = off + 24;
    let dirs = match int_le(b, opt, 2) {
        0x10B => 96,
        0x20B => 112,
        _ => return None,
    };
    if b.len() < opt + dirs {
        return None;
    }
    const PE_WINDOWS: [u64; 4] = [1, 2, 3, 9];
    if !PE_WINDOWS.contains(&int_le(b, opt + 68, 2)) {
        return None;
    }
    let count = int_le(b, opt + dirs - 4, 4);
    let clr = if count > 14 {
        b.get(opt + dirs + 112..opt + dirs + 120)
    } else {
        Some(&[0u8; 8][..])
    };
    match clr {
        Some(c) if c.len() == 8 && c.iter().all(|x| *x == 0) => Some("Windows"),
        _ => None,
    }
}

/// The CPU its e_machine names when openSUSE does not build
/// that CPU; None for every other ELF. EI_OSABI proves
/// nothing: one byte, and Linux runs and links an x86-64 ELF
/// that says FreeBSD.
fn elf_platform(b: &[u8]) -> Option<&'static str> {
    if b.len() < 20 || !matches!(b[5], 1 | 2) {
        return None;
    }
    let machine = if b[5] == 1 {
        u16le(b, 18).unwrap_or(0)
    } else {
        u16be(b, 18).unwrap_or(0)
    };
    // e_machine of CPUs openSUSE does not build; any other may
    // be one it builds, or code Linux loads (BPF, GPU)
    Some(match machine {
        2 | 18 | 43 => "SPARC",
        4 => "m68k",
        8 | 10 => "MIPS",
        15 => "PA-RISC",
        42 => "SuperH",
        50 => "IA-64",
        0x9026 => "Alpha",
        _ => return None,
    })
}

/// platform() of an ar member's first bytes: a COFF short
/// import object (an MSVC import library holds one per
/// function) is Windows.
fn member_platform(m: &[u8]) -> Option<&'static str> {
    if m.get(..4) == Some(b"\0\0\xff\xff".as_slice())
        && m.len() >= 8
        && m.get(4..6) == Some(b"\0\0".as_slice())
    {
        return if COFF_MACHINES.contains(&u16le(m, 6).unwrap_or(0)) {
            Some("Windows")
        } else {
            None
        };
    }
    let k = kind(m, "")?;
    if k.starts_with("ar archive") {
        return None;
    }
    platform(m, k)
}

/// Whether window `w` carries information: 5+ bits per byte
/// and no byte over a quarter of it. Zero padding (lld's
/// mips-gp-disp.so test input) and the symbol names of string
/// tables fall short; machine code does not.
fn lively(w: &[u8]) -> bool {
    if w.is_empty() {
        return false;
    }
    let mut counts = [0u64; 256];
    for &byte in w {
        counts[byte as usize] += 1;
    }
    let n = w.len() as f64;
    let mut max = 0u64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c == 0 {
            continue;
        }
        max = max.max(c);
        let p = c as f64 / n;
        entropy -= p * p.log2();
    }
    if max * 4 > w.len() as u64 {
        return false;
    }
    entropy >= 5.0
}

/// [(start, end)] of the executable sections of the ELF image
/// `b` (its PF_X segments when the section table lies past
/// `b`), offset by `base`.
fn elf_code(b: &[u8], base: usize) -> Vec<(usize, usize)> {
    if b.len() < 64
        || b.get(..4) != Some(b"\x7fELF".as_slice())
        || !matches!(b[4], 1 | 2)
        || !matches!(b[5], 1 | 2)
    {
        return Vec::new();
    }
    elf_code_inner(b, base).unwrap_or_default()
}

fn elf_code_inner(b: &[u8], base: usize) -> Option<Vec<(usize, usize)>> {
    let little = b[5] == 1;
    let wide = b[4] == 2;
    let u16 = |b: &[u8], off: usize| -> Option<u16> {
        if little {
            u16le(b, off)
        } else {
            u16be(b, off)
        }
    };
    let u32 = |b: &[u8], off: usize| -> Option<u32> {
        if little {
            u32le(b, off)
        } else {
            u32be(b, off)
        }
    };
    let u64 = |b: &[u8], off: usize| -> Option<u64> {
        if little {
            u64le(b, off)
        } else {
            u64be(b, off)
        }
    };
    let (phoff, shoff) = if wide {
        (u64(b, 0x20)? as usize, u64(b, 0x28)? as usize)
    } else {
        (u32(b, 0x1C)? as usize, u32(b, 0x20)? as usize)
    };
    let (phsz, phn, shsz, shn) = if wide {
        (
            u16(b, 0x36)? as usize,
            u16(b, 0x38)? as usize,
            u16(b, 0x3A)? as usize,
            u16(b, 0x3C)? as usize,
        )
    } else {
        (
            u16(b, 0x2A)? as usize,
            u16(b, 0x2C)? as usize,
            u16(b, 0x2E)? as usize,
            u16(b, 0x30)? as usize,
        )
    };
    if shn != 0
        && (shsz == 40 || shsz == 64)
        && shn <= 4096
        && shoff.saturating_add(shn.saturating_mul(shsz)) <= b.len()
    {
        let mut out = Vec::new();
        for i in 0..shn {
            let o = shoff + i * shsz;
            let (typ, flags, off, size) = if wide {
                (
                    u32(b, o + 4)?,
                    u64(b, o + 8)?,
                    u64(b, o + 24)? as usize,
                    u64(b, o + 32)? as usize,
                )
            } else {
                (
                    u32(b, o + 4)?,
                    u32(b, o + 8)? as u64,
                    u32(b, o + 16)? as usize,
                    u32(b, o + 20)? as usize,
                )
            };
            if flags & 0x4 != 0 && typ != 8 && size != 0 {
                // SHF_EXECINSTR, not SHT_NOBITS
                out.push((base + off, base + off + size));
            }
        }
        return Some(out);
    }
    // The section table lies past b: the PF_X segments.
    let mut out = Vec::new();
    if phn != 0
        && (phsz == 32 || phsz == 56)
        && phn <= 4096
        && phoff.saturating_add(phn.saturating_mul(phsz)) <= b.len()
    {
        for i in 0..phn {
            let o = phoff + i * phsz;
            let (typ, flags, off, size) = if wide {
                (
                    u32(b, o)?,
                    u32(b, o + 4)?,
                    u64(b, o + 8)? as usize,
                    u64(b, o + 32)? as usize,
                )
            } else {
                (
                    u32(b, o)?,
                    u32(b, o + 24)?,
                    u32(b, o + 4)? as usize,
                    u32(b, o + 16)? as usize,
                )
            };
            if typ == 1 && flags & 1 != 0 && size != 0 {
                // PT_LOAD, PF_X
                out.push((base + off, base + off + size));
            }
        }
    }
    Some(out)
}

/// The ar archive's symbol and name tables: only these
/// members hold no binary.
const AR_TABLES: [&[u8]; 7] = [
    b"/",
    b"//",
    b"/SYM64/",
    b"/<ECSYMBOLS>/",
    b"__.SYMDEF",
    b"__.SYMDEF SORTED",
    b"ARFILENAMES/",
];

/// (start, size) of each member of the ar archive `b` but its
/// symbol and name tables, which archives of the same objects
/// for another arch share.
fn ar_members(b: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut off = 8usize;
    while off.saturating_add(60) <= b.len() {
        let name = rstrip_ws(&b[off..off + 16]);
        let size = match ar_size(&b[off + 48..off + 58]) {
            Some(s) if s >= 0 => s as usize,
            _ => return out,
        };
        if !AR_TABLES.contains(&name) {
            out.push((off + 60, size));
        }
        let advance = 60usize.saturating_add(size).saturating_add(size & 1);
        if advance == 0 {
            return out;
        }
        off = off.saturating_add(advance);
    }
    out
}

fn rstrip_ws(b: &[u8]) -> &[u8] {
    let mut end = b.len();
    while end > 0 && (b[end - 1] as char).is_whitespace() {
        end -= 1;
    }
    &b[..end]
}

/// An ar member size field: decimal, whitespace-trimmed; None
/// when it does not parse.
fn ar_size(field: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(field).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    let text = strip_underscores(text)?;
    text.parse::<i64>().ok()
}

/// ranges sorted, the ones a section alignment apart joined
/// (.plt and .text).
fn merged(ranges: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    let mut sorted = ranges;
    sorted.sort();
    let mut out: Vec<(usize, usize)> = Vec::new();
    for (lo, hi) in sorted {
        if let Some(last) = out.last_mut() {
            if lo.saturating_sub(last.1) <= 64 {
                last.1 = last.1.max(hi);
                continue;
            }
        }
        out.push((lo, hi));
    }
    out
}

/// The first offset at or past `from` where `needle` occurs
/// in `haystack`, or None. The script's `bytes.find`.
fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() {
        return Some(from.min(haystack.len()));
    }
    if needle.len() > haystack.len() {
        return None;
    }
    let last_start = haystack.len() - needle.len();
    let mut i = from.min(last_start + 1);
    while i <= last_start {
        let rel = haystack[i..=last_start]
            .iter()
            .position(|&c| c == needle[0])?;
        let at = i + rel;
        if &haystack[at..at + needle.len()] == needle {
            return Some(at);
        }
        i = at + 1;
    }
    None
}

/// The first lively() window of up to 4 KiB in ranges, at
/// least `least` bytes long, that is found once in buf; empty
/// when none.
fn window(buf: &[u8], ranges: &[(usize, usize)], least: usize) -> Vec<u8> {
    for &(lo, hi) in ranges {
        let hi = hi.min(buf.len());
        if hi <= lo {
            continue;
        }
        let n = HEAD.min(hi - lo);
        if n < least {
            continue;
        }
        let mut offs: Vec<usize> = (lo..hi - n + 1).step_by(n).take(64).collect();
        offs.push(hi - n);
        for off in offs {
            let w = &buf[off..off + n];
            if lively(w) && find(buf, w, 0) == Some(off) && find(buf, w, off + 1).is_none() {
                return w.to_vec();
            }
        }
    }
    Vec::new()
}

/// Up to 4 KiB of `buf` that is lively() and found once in it,
/// from the hit's own code: an ELF's executable sections (a
/// small helper's whole .text, 256 B or more), an ar archive's
/// members (their code when they are ELF objects), and else, or
/// when none of those qualifies, past the first 4 KiB of
/// headers. Empty when no window qualifies: the sha256 still
/// finds a verbatim copy.
fn fingerprint(buf: &[u8], k: &str) -> Vec<u8> {
    let mut code: Vec<(usize, usize)> = Vec::new();
    let mut data: Vec<(usize, usize)> = Vec::new();
    if k.starts_with("ELF") {
        code = elf_code(buf, 0);
    } else if k.starts_with("ar archive") {
        for (start, size) in ar_members(buf) {
            let member = buf.get(start..start.saturating_add(size)).unwrap_or(&[]);
            let r = elf_code(member, start);
            if r.is_empty() {
                data.push((start, start + size));
            } else {
                code.extend(r);
            }
        }
    }
    let rest = vec![(if buf.len() >= 2 * HEAD { HEAD } else { 0 }, buf.len())];
    let w = window(buf, &merged(code), MIN_CODE);
    if !w.is_empty() {
        return w;
    }
    let w = window(buf, &data, PRINT);
    if !w.is_empty() {
        return w;
    }
    window(buf, &rest, PRINT)
}

/// Whether `tail`, a file's last bytes, holds a zip end record
/// that unzip or zipfile would read a zip by, whatever precedes
/// it: its central directory (or zip64 locator) right before
/// it, or, when that lies past tail, the record ending the file.
fn zip_end(tail: &[u8]) -> bool {
    let mut i = match tail.windows(4).rposition(|w| w == b"PK\x05\x06") {
        Some(i) => i as isize,
        None => return false,
    };
    while i >= 0 {
        let pos = i as usize;
        if pos + 22 <= tail.len() {
            let size = u32le(tail, pos + 12).unwrap_or(0) as usize;
            let note = u16le(tail, pos + 20).unwrap_or(0) as usize;
            if (pos >= 20 && tail.get(pos - 20..pos - 16) == Some(b"PK\x06\x07".as_slice()))
                || (size > 0
                    && size <= pos
                    && tail.get(pos - size..pos - size + 4) == Some(b"PK\x01\x02".as_slice()))
                || (size > pos && pos + 22 + note == tail.len())
            {
                return true;
            }
        }
        i = match tail[..i as usize]
            .windows(4)
            .rposition(|w| w == b"PK\x05\x06")
        {
            Some(j) => j as isize,
            None => -1,
        };
    }
    false
}

/// (sha256, fingerprint, platform) of the hit `b` of kind `k`:
/// the fingerprint is up to 4 KiB of the hit's own code, the
/// platform the other one the file is for, or "".
fn digest(b: &[u8], k: &str) -> (String, String, String) {
    let buf = &b[..b.len().min(FP_CAP)];
    let end = b.iter().rposition(|c| *c != 0).map_or(0, |p| p + 1);
    let tail_start = b.len().saturating_sub(TAIL);
    let tail = &b[tail_start..];
    let whole = k.starts_with("ar archive")
        || (k.starts_with("Mach-O")
            && (b.get(..4) == Some(b"\xca\xfe\xba\xbe".as_slice())
                || b.get(..4) == Some(b"\xca\xfe\xba\xbf".as_slice())));
    // an ar archive and a fat Mach-O are judged member by member
    let mut plat = if whole {
        if k.starts_with("ar archive") {
            ar_platform(b)
        } else {
            fat_platform(b)
        }
    } else {
        None
    };
    if !whole {
        let p = platform(buf, k);
        // nothing but zeros past what the format itself accounts
        // for: a zip or a Linux binary appended to a Windows or
        // Apple header is no artifact of one
        let ext = if p.is_some() { extent(buf, k) } else { None };
        plat = match (p, ext) {
            (Some(p), Some(e)) if end <= e => Some(p.to_string()),
            _ => None,
        };
    }
    if plat.is_some() && zip_end(tail) {
        plat = None;
    }
    (
        sha256_hex(b),
        hex(&fingerprint(buf, k)),
        plat.unwrap_or_default(),
    )
}

/// The other platform every member of the ar archive `b` is
/// for, or None: a member that may be for one openSUSE builds,
/// a thin archive (its members lie elsewhere), no member, or a
/// header that does not parse. Only the archive's leading
/// members may be its symbol and name tables, and only when
/// they hold no binary.
fn ar_platform(b: &[u8]) -> Option<String> {
    if b.get(..8) != Some(b"!<arch>\n".as_slice()) {
        return None;
    }
    let mut found: HashSet<&'static str> = HashSet::new();
    let mut tables = 0usize;
    let mut pos = 8usize;
    loop {
        if pos >= b.len() {
            // end of the archive: what its members showed
            let mut v: Vec<&str> = found.into_iter().collect();
            v.sort_unstable();
            return if v.is_empty() {
                None
            } else {
                Some(v.join("/"))
            };
        }
        let hdr = b.get(pos..pos + 60)?;
        let size = ar_size(&hdr[48..58])?;
        if hdr[58..60] != *b"`\n" || size < 0 {
            return None;
        }
        let size = size as usize;
        let name = String::from_utf8_lossy(rstrip_ws(&hdr[..16])).into_owned();
        // BSD ar (macOS): "#1/N" puts the N-byte name first in the member's data
        let lead = if name.starts_with("#1/")
            && !name[3..].is_empty()
            && name[3..].chars().all(|c| c.is_ascii_digit())
        {
            name[3..].parse::<usize>().ok().unwrap_or(0)
        } else {
            0
        };
        if lead > size.min(HEAD) {
            return None;
        }
        let have = size.min(lead + HEAD);
        let body = b.get(pos + 60..pos + 60 + have)?;
        let (name, body) = if lead != 0 {
            let name_bytes = &body[..lead];
            let end = name_bytes
                .iter()
                .rposition(|c| *c != 0)
                .map_or(0, |p| p + 1);
            (
                String::from_utf8_lossy(&name_bytes[..end]).into_owned(),
                &body[lead..],
            )
        } else {
            (name, body)
        };
        if AR_TABLES.contains(&name.as_bytes())
            && found.is_empty()
            && tables < 4
            && kind(body, "").is_none()
            && (!["//", "ARFILENAMES/"].contains(&name.as_str())
                || body
                    .iter()
                    .all(|c| (0x20..=0x7E).contains(c) || *c == b'\n' || *c == 0))
        {
            tables += 1;
        } else {
            let p = member_platform(body)?;
            found.insert(p);
        }
        // the rest of the member's data, then the pad byte,
        // which the last member may lack
        let after = pos + 60 + size;
        if after > b.len() {
            return None;
        }
        pos = after + (size & 1);
    }
}

/// Apple when every slice of the fat Mach-O `b` lies inside it
/// and starts as a thin Mach-O, and the bytes around them are
/// zeros; else None.
fn fat_platform(b: &[u8]) -> Option<String> {
    if b.len() < 8 {
        return None;
    }
    let wide = b.get(..4) == Some(b"\xca\xfe\xba\xbf".as_slice());
    let entry = if wide { 32 } else { 20 };
    let n = u32be(b, 4)? as usize;
    if !(1..45).contains(&n) {
        return None;
    }
    let table = b.get(8..8 + n * entry)?;
    let mut slices: Vec<(usize, usize)> = Vec::new();
    for i in 0..n {
        let (off, size) = if wide {
            (
                u64be(table, i * entry + 8)? as usize,
                u64be(table, i * entry + 16)? as usize,
            )
        } else {
            (
                u32be(table, i * entry + 8)? as usize,
                u32be(table, i * entry + 12)? as usize,
            )
        };
        slices.push((off, size));
    }
    slices.sort();
    let mut pos = 8 + n * entry;
    for (off, size) in slices {
        if off < pos || size < 4 {
            return None;
        }
        if !b.get(pos..off).is_some_and(|g| g.iter().all(|c| *c == 0)) {
            return None;
        }
        const MACHO_THIN: [&[u8]; 4] = [
            b"\xfe\xed\xfa\xce",
            b"\xfe\xed\xfa\xcf",
            b"\xce\xfa\xed\xfe",
            b"\xcf\xfa\xed\xfe",
        ];
        if !MACHO_THIN.contains(&b.get(off..off + 4).unwrap_or(&[])) {
            return None;
        }
        if off.saturating_add(size) > b.len() {
            return None;
        }
        pos = off + size;
    }
    if b.get(pos..).is_some_and(|r| r.iter().all(|c| *c == 0)) {
        Some("Apple".to_string())
    } else {
        None
    }
}

/// Run `tool -dc` on `input`, the decompressor's whole output
/// (capped at 1 GiB), or why it did not decompress. The
/// script's `compressed()` drains the same stream; a tool that
/// fails after some output still reports the archive unread,
/// rather than its partial members.
fn decompress_with_tool(name: &str, tool: &Path, input: &[u8]) -> Result<Vec<u8>, String> {
    let mut child = Command::new(tool)
        .arg("-dc")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot run {name}: {e}"))?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let input = input.to_vec();
    let feeder = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let mut out = Vec::new();
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut buf = [0u8; 1 << 20];
    let mut kill = false;
    let read_result = loop {
        use std::io::Read;
        match stdout.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if out.len() + n > DECOMPRESSED_CAP {
                    kill = true;
                    break Err(format!(
                        "decompressed past {} bytes, not scanned",
                        DECOMPRESSED_CAP
                    ));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) => {
                kill = true;
                break Err(format!("cannot read {name} output: {e}"));
            }
        }
    };
    if kill {
        // still producing output: stop it, or wait() never returns
        let _ = child.kill();
    }
    let status = child
        .wait()
        .map_err(|e| format!("cannot wait for {name}: {e}"))?;
    let _ = feeder.join();
    read_result?;
    if !status.success() {
        return Err(format!("{name} -dc failed"));
    }
    Ok(out)
}

/// Run `rpm2cpio` on `rpm`: its whole cpio stream (capped at
/// 1 GiB) and whether it exited cleanly. The shipped check
/// reads the stream first and reports the failure after it,
/// as the script does.
fn run_rpm2cpio(tool: &Path, rpm: &Path) -> Result<(Vec<u8>, bool), String> {
    let mut child = Command::new(tool)
        .arg(rpm)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot run rpm2cpio: {e}"))?;
    let mut out = Vec::new();
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut buf = [0u8; 1 << 20];
    let mut kill = false;
    let read_result = loop {
        use std::io::Read;
        match stdout.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if out.len() + n > DECOMPRESSED_CAP {
                    kill = true;
                    break Err("payload over 1 GiB, not scanned".to_string());
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) => {
                kill = true;
                break Err(format!("cannot read rpm2cpio output: {e}"));
            }
        }
    };
    if kill {
        let _ = child.kill();
    }
    let status = child
        .wait()
        .map_err(|e| format!("cannot wait for rpm2cpio: {e}"))?;
    read_result?;
    Ok((out, status.success()))
}

impl Scan {
    /// Judge one file whose bytes are `bytes` (the whole
    /// member, or the whole file), at `depth`, with the
    /// member's declared `size`.
    fn item(
        &mut self,
        path: String,
        bytes: &[u8],
        depth: usize,
        size: usize,
        tools: &ExternalTools,
    ) {
        self.members += 1;
        let head = &bytes[..bytes.len().min(HEAD)];
        if let Some(k) = kind(head, &path) {
            let (sha, fp, plat) = digest(bytes, k);
            self.hits.push(Hit {
                path,
                kind: k.to_string(),
                sha256: sha,
                fingerprint: fp,
                platform: plat,
            });
            return;
        }
        const UNSUPPORTED: [(&[u8], &str); 2] = [
            (b"7z\xbc\xaf\x27\x1c", "7z archive"),
            (b"Rar!\x1a\x07", "rar archive"),
        ];
        for (magic, what) in UNSUPPORTED {
            if head.starts_with(magic) {
                self.unknown
                    .push((path, format!("a {what}, which this scan cannot read")));
                return;
            }
        }
        let Some(fmt) = archive(head) else {
            return;
        };
        if depth > 1 {
            return;
        }
        self.container(&path, fmt, bytes, depth + 1, Some(size), tools);
    }

    /// Judge the container `bytes` of format `fmt` at `depth`,
    /// whose declared `size` is known for a zip inside an
    /// archive (the nested-zip cap) and None elsewhere.
    fn container(
        &mut self,
        path: &str,
        fmt: Container,
        bytes: &[u8],
        depth: usize,
        size: Option<usize>,
        tools: &ExternalTools,
    ) {
        let sep = if depth == 1 { ":" } else { "!" };
        let name = match fmt {
            Container::Compressed => "compressed",
            Container::Tar => "tar",
            Container::Cpio => "cpio",
            Container::Zip => "zip",
        };
        let result = match fmt {
            Container::Compressed => {
                self.compressed(path, bytes, depth, tools);
                Ok(())
            }
            Container::Tar => self.tar(path, bytes, depth, sep, tools),
            Container::Cpio => self.cpio(path, bytes, depth, sep, tools),
            Container::Zip => {
                if size.is_some_and(|s| s > NESTED_ZIP_CAP) {
                    self.unknown.push((
                        path.to_string(),
                        "nested zip over 256 MiB, not scanned".into(),
                    ));
                    return;
                }
                self.zip(path, bytes, depth, sep, tools)
            }
        };
        if let Err(e) = result {
            self.unknown.push((
                path.to_string(),
                format!("cannot read the {name} archive: {e}"),
            ));
        }
    }

    /// Judge a compressed stream: decompress it (gzip by the
    /// crate's own decoder, xz/zstd/bzip2 by the tool), then
    /// judge what comes out — a container, or a binary the
    /// compression wrapped.
    fn compressed(&mut self, path: &str, bytes: &[u8], depth: usize, tools: &ExternalTools) {
        let head = &bytes[..bytes.len().min(HEAD)];
        let (name, tool): (&str, Option<&Path>) = if head.starts_with(b"\x1f\x8b") {
            ("gzip", None)
        } else if head.starts_with(b"\xfd7zXZ\x00") {
            ("xz", tools.xz.as_deref())
        } else if head.starts_with(b"(\xb5/\xfd") {
            ("zstd", tools.zstd.as_deref())
        } else if head.starts_with(b"BZh") {
            ("bzip2", tools.bzip2.as_deref())
        } else {
            return;
        };
        let inner = if name == "gzip" {
            match gunzip(bytes) {
                Ok(inner) => inner,
                Err(e) => {
                    self.unknown.push((
                        path.to_string(),
                        format!("cannot read the compressed archive: {e}"),
                    ));
                    return;
                }
            }
        } else {
            let Some(tool) = tool else {
                self.unknown
                    .push((path.to_string(), format!("no {name} to decompress it")));
                self.host = true;
                return;
            };
            match decompress_with_tool(name, tool, bytes) {
                Ok(inner) => inner,
                Err(e) => {
                    self.unknown.push((
                        path.to_string(),
                        format!("cannot read the compressed archive: {e}"),
                    ));
                    return;
                }
            }
        };
        let ihead = &inner[..inner.len().min(HEAD)];
        match archive(ihead) {
            Some(fmt @ (Container::Tar | Container::Cpio | Container::Zip)) => {
                self.container(path, fmt, &inner, depth, None, tools)
            }
            _ => {
                if let Some(k) = kind(ihead, path) {
                    let (sha, fp, plat) = digest(&inner, k);
                    self.hits.push(Hit {
                        path: path.to_string(),
                        kind: format!("{k} (compressed)"),
                        sha256: sha,
                        fingerprint: fp,
                        platform: plat,
                    });
                }
            }
        }
    }

    /// Judge the members of the tar archive `bytes`.
    fn tar(
        &mut self,
        path: &str,
        bytes: &[u8],
        depth: usize,
        sep: &str,
        tools: &ExternalTools,
    ) -> Result<(), String> {
        let mut pos = 0usize;
        let mut longname: Option<String> = None;
        let mut pending_pax: Option<Pax> = None;
        let mut global_pax: Option<Pax> = None;
        let mut after_special = false;
        loop {
            let header = tar_header(bytes, pos, pos == 0 || after_special, !after_special)?;
            let Some(header) = header else {
                return Ok(());
            };
            after_special = false;
            let TarHeader {
                name,
                size,
                typeflag,
                data_start,
                data_end,
                sparse,
            } = header;
            let padded_end = data_start.saturating_add(tar_block(size));
            match typeflag {
                b'L' | b'K' => {
                    // a GNU longname names the next member; a
                    // longlink names its link, which the scan
                    // does not use — but the next header must
                    // follow either, as for a longname
                    let data = &bytes[data_start..data_end.min(bytes.len())];
                    if typeflag == b'L' {
                        longname = Some(
                            String::from_utf8_lossy(
                                &data[..data.iter().position(|c| *c == 0).unwrap_or(data.len())],
                            )
                            .into_owned(),
                        );
                    }
                    if data_end > bytes.len() {
                        return Err("empty header".to_string());
                    }
                    after_special = true;
                    pos = padded_end;
                }
                b'x' | b'g' | b'X' => {
                    let data = &bytes[data_start..data_end.min(bytes.len())];
                    let parsed = parse_pax(data, pos == 0)?;
                    let Some(pax) = parsed else {
                        // a malformed pax record mid-archive ends it
                        return Ok(());
                    };
                    if typeflag == b'g' {
                        global_pax = Some(merge_pax(global_pax, pax));
                    } else {
                        pending_pax = Some(merge_pax(global_pax.clone(), pax));
                    }
                    if data_end > bytes.len() {
                        return Err("empty header".to_string());
                    }
                    after_special = true;
                    pos = padded_end;
                }
                b'S' => {
                    // a GNU sparse member: extended headers hold
                    // 21 more structs each, then the stored data,
                    // which the structs place at their offsets
                    // with holes as zeros, to the original size
                    let Some(mut sparse) = sparse else {
                        return Err("invalid header".to_string());
                    };
                    let mut data_start = data_start;
                    while sparse.isextended {
                        if data_start.saturating_add(512) > bytes.len() {
                            return Err("unexpected end of data".to_string());
                        }
                        let ext = &bytes[data_start..data_start + 512];
                        for i in 0..21 {
                            let off = tar_number(ext, i * 24, i * 24 + 12);
                            let num = tar_number(ext, i * 24 + 12, i * 24 + 24);
                            match (off, num) {
                                (Ok(off), Ok(num)) if off >= 0 && num >= 0 => {
                                    if off != 0 && num != 0 {
                                        sparse.structs.push((off as usize, num as usize));
                                    }
                                }
                                _ => break,
                            }
                        }
                        sparse.isextended = ext[504] != 0;
                        data_start += 512;
                    }
                    let stored_end = data_start.saturating_add(size);
                    let stored = if data_start >= bytes.len() {
                        &[][..]
                    } else {
                        &bytes[data_start..stored_end.min(bytes.len())]
                    };
                    let mut member_name = longname.take().unwrap_or(name);
                    let mut origsize = sparse.origsize;
                    if let Some(pax) = pending_pax.take().or_else(|| global_pax.clone()) {
                        if let Some(p) = pax.path {
                            member_name = p;
                        }
                        if let Some(s) = pax.size {
                            origsize = s;
                        }
                    }
                    let expanded = expand_sparse(&sparse.structs, origsize, stored);
                    let member_path = format!("{path}{sep}{member_name}");
                    self.item(member_path, &expanded, depth, origsize, tools);
                    if stored_end > bytes.len() {
                        return Err("unexpected end of data".to_string());
                    }
                    pos = data_start.saturating_add(tar_block(size));
                }
                _ => {
                    let mut name = longname.take().unwrap_or(name);
                    let mut size = size;
                    if let Some(pax) = pending_pax.take().or_else(|| global_pax.clone()) {
                        if let Some(p) = pax.path {
                            name = p;
                        }
                        if let Some(s) = pax.size {
                            size = s;
                        }
                    }
                    let data_end = data_start.saturating_add(size);
                    let padded_end = data_start.saturating_add(tar_block(size));
                    let is_reg = matches!(typeflag, b'0' | b'\0' | b'7');
                    let builtin = matches!(
                        typeflag,
                        b'0' | b'\0' | b'1' | b'2' | b'3' | b'4' | b'5' | b'6' | b'7'
                    );
                    if is_reg {
                        // a member whose data runs past the archive
                        // is unread, and judged by no one: tarfile
                        // raises while fetching it, so no hit is
                        // recorded for the bytes that are there
                        if data_end > bytes.len() {
                            return Err("unexpected end of data".to_string());
                        }
                        let member_path = format!("{path}{sep}{name}");
                        self.item(
                            member_path,
                            &bytes[data_start..data_end],
                            depth,
                            size,
                            tools,
                        );
                    } else if !builtin {
                        // an unknown type: its data blocks are skipped
                        if data_end > bytes.len() {
                            return Err("unexpected end of data".to_string());
                        }
                    }
                    pos = if is_reg || !builtin {
                        padded_end
                    } else {
                        data_start
                    };
                }
            }
        }
    }

    /// Judge the regular files of the newc cpio archive `bytes`.
    fn cpio(
        &mut self,
        path: &str,
        bytes: &[u8],
        depth: usize,
        sep: &str,
        tools: &ExternalTools,
    ) -> Result<(), String> {
        let mut iter = CpioIter::new(bytes);
        while let Some(entry) = iter.next_entry() {
            let (name, body, size) = entry?;
            let member_path = format!("{path}{sep}{name}");
            self.item(member_path, &body, depth, size, tools);
        }
        Ok(())
    }

    /// Judge the members of the zip archive `bytes`.
    fn zip(
        &mut self,
        path: &str,
        bytes: &[u8],
        depth: usize,
        sep: &str,
        tools: &ExternalTools,
    ) -> Result<(), String> {
        let entries = read_zip(bytes)?;
        for entry in entries {
            if entry.name.ends_with('/') {
                continue;
            }
            let member = format!("{path}{sep}{}", entry.name);
            match read_zip_member(bytes, &entry) {
                Ok(data) => {
                    self.item(member, &data, depth, entry.size as usize, tools);
                }
                Err(ZipMemberError::UnsupportedMethod) => {
                    self.unknown.push((
                        member,
                        format!("zip method {} is not readable here", entry.method),
                    ));
                }
                Err(ZipMemberError::Encrypted) => {
                    self.unknown
                        .push((member, "an encrypted zip member".to_string()));
                }
                Err(ZipMemberError::Bad(e)) => {
                    self.unknown
                        .push((member, format!("cannot read this zip member: {e}")));
                }
            }
        }
        Ok(())
    }
}

/// Judge one file of the checkout: its hits, what could not be
/// read completely, and its archive members judged. The
/// top-level file itself is not counted as a member.
pub fn scan_bytes(name: &str, bytes: &[u8], tools: &ExternalTools) -> Scan {
    let mut s = Scan::new();
    let head = &bytes[..bytes.len().min(HEAD)];
    if bytes.starts_with(LFS) {
        s.unknown.push((
            name.to_string(),
            "a git-lfs pointer: the object is not fetched".to_string(),
        ));
        return s;
    }
    const UNSUPPORTED: [(&[u8], &str); 2] = [
        (b"7z\xbc\xaf\x27\x1c", "7z archive"),
        (b"Rar!\x1a\x07", "rar archive"),
    ];
    for (magic, what) in UNSUPPORTED {
        if head.starts_with(magic) {
            s.unknown.push((
                name.to_string(),
                format!("a {what}, which this scan cannot read"),
            ));
            return s;
        }
    }
    let fmt = archive(head);
    if let Some(k) = kind(head, name) {
        let (sha, fp, plat) = digest(bytes, k);
        s.hits.push(Hit {
            path: name.to_string(),
            kind: k.to_string(),
            sha256: sha,
            fingerprint: fp,
            platform: plat,
        });
    } else if fmt == Some(Container::Zip) {
        if let Err(e) = s.zip(name, bytes, 1, ":", tools) {
            s.unknown.push((
                name.to_string(),
                format!("cannot read the zip archive: {e}"),
            ));
        }
    } else if let Some(fmt) = fmt {
        s.container(name, fmt, bytes, 1, None, tools);
    }
    s
}

/// A pax header's overrides for the next member: its path, and
/// its size.
#[derive(Debug, Clone, Default)]
struct Pax {
    path: Option<String>,
    size: Option<usize>,
}

/// `new` over `base`: a later pax header's records win where
/// they name a field.
fn merge_pax(base: Option<Pax>, new: Pax) -> Pax {
    let mut base = base.unwrap_or_default();
    if new.path.is_some() {
        base.path = new.path;
    }
    if new.size.is_some() {
        base.size = new.size;
    }
    base
}

/// A tar member's data rounded up to a whole 512-byte block.
fn tar_block(size: usize) -> usize {
    size.saturating_add(511) / 512 * 512
}

/// The expanded content of a GNU sparse member: the stored
/// bytes placed at the structs' offsets, holes read as zeros,
/// to the original size. A struct past the end, or stored bytes
/// past what is there, contribute nothing.
fn expand_sparse(structs: &[(usize, usize)], origsize: usize, stored: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; origsize];
    let mut realpos = 0usize;
    for &(offset, numbytes) in structs {
        let take = numbytes
            .min(origsize.saturating_sub(offset))
            .min(stored.len().saturating_sub(realpos));
        if take > 0 {
            out[offset..offset + take].copy_from_slice(&stored[realpos..realpos + take]);
        }
        realpos = realpos.saturating_add(numbytes);
    }
    out
}

/// Parse the pax records in `data` (a pax header member's
/// data): `%d %s=%s\n` records, the length counting the length
/// field itself and the newline. A malformed record is an
/// invalid header when `strict` (the first header) and a clean
/// end of the archive otherwise — tarfile stops at a bad header
/// mid-archive. Ok(None) is that clean end.
fn parse_pax(data: &[u8], strict: bool) -> Result<Option<Pax>, String> {
    let mut pax = Pax::default();
    let mut pos = 0usize;
    let bad = |strict: bool| -> Result<Option<Pax>, String> {
        if strict {
            Err("invalid header".to_string())
        } else {
            Ok(None)
        }
    };
    while pos < data.len() && data[pos] != 0 {
        // the length prefix: decimal digits and a space
        let mut end = pos;
        while end < data.len() && data[end].is_ascii_digit() {
            end += 1;
        }
        if end == pos || end >= data.len() || data[end] != b' ' {
            return bad(strict);
        }
        let length: usize = match std::str::from_utf8(&data[pos..end])
            .ok()
            .and_then(|s| s.parse().ok())
        {
            Some(n) => n,
            None => return bad(strict),
        };
        if length < 5 || pos.saturating_add(length) > data.len() {
            return bad(strict);
        }
        let record_end = pos + length - 1;
        if data[record_end] != b'\n' {
            return bad(strict);
        }
        let kv = &data[end + 1..record_end];
        if let Some(eq) = kv.iter().position(|c| *c == b'=') {
            // an empty keyword is not a record at all
            if eq == 0 {
                return bad(strict);
            }
            let (keyword, value) = (&kv[..eq], &kv[eq + 1..]);
            if keyword == b"path" {
                pax.path = Some(String::from_utf8_lossy(value).into_owned());
            } else if keyword == b"size" {
                match std::str::from_utf8(value)
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok())
                {
                    Some(n) => pax.size = Some(n),
                    None => return bad(strict),
                }
            }
        } else if !kv.is_empty() {
            // a record without '=': the framing is broken
            return bad(strict);
        }
        pos += length;
    }
    Ok(Some(pax))
}

/// A parsed tar header: its name, size, type, data span, and
/// for a GNU sparse member the structs, extension flag and
/// original size its header holds.
struct TarHeader {
    name: String,
    size: usize,
    typeflag: u8,
    data_start: usize,
    data_end: usize,
    sparse: Option<SparseHeader>,
}

/// What a GNU sparse member's header holds: the sparse structs
/// (offset, bytes) from the header itself, whether extended
/// headers follow, and the file's original size.
struct SparseHeader {
    structs: Vec<(usize, usize)>,
    isextended: bool,
    origsize: usize,
}

/// Parse the sparse structs of a GNU sparse header: up to four
/// (offset, bytes) pairs at 386..482, the extension flag at
/// 482, and the original size at 483..495. A struct whose
/// fields do not parse ends the list; a bad original size is
/// an invalid header.
fn sparse_header(hdr: &[u8]) -> Result<SparseHeader, ()> {
    let mut structs = Vec::new();
    let mut pos = 386usize;
    for _ in 0..4 {
        let Ok(off) = tar_number(hdr, pos, pos + 12) else {
            break;
        };
        let Ok(num) = tar_number(hdr, pos + 12, pos + 24) else {
            break;
        };
        if off < 0 || num < 0 {
            break;
        }
        structs.push((off as usize, num as usize));
        pos += 24;
    }
    let isextended = hdr[482] != 0;
    let origsize = tar_number(hdr, 483, 495)?;
    if origsize < 0 {
        return Err(());
    }
    Ok(SparseHeader {
        structs,
        isextended,
        origsize: origsize as usize,
    })
}

/// One tar header at `pos`, or None for a clean end of the archive. A bad
/// checksum or a number field that does not parse is an error
/// when `strict` (the first header, or the one after a
/// longname/pax header) and a clean end otherwise — tarfile
/// stops at a bad header mid-archive. After a longname/pax
/// header there must be a next header: its absence is an empty
/// header. `dircheck` is false for the member after a
/// longname/pax header, whose trailing-slash name stays a file.
fn tar_header(
    bytes: &[u8],
    pos: usize,
    strict: bool,
    dircheck: bool,
) -> Result<Option<TarHeader>, String> {
    if pos >= bytes.len() {
        if strict {
            return Err(if pos == 0 {
                "empty file".to_string()
            } else {
                "empty header".to_string()
            });
        }
        return Ok(None);
    }
    if bytes.len() - pos < 512 {
        if strict {
            return Err("truncated header".to_string());
        }
        return Ok(None);
    }
    let hdr = &bytes[pos..pos + 512];
    if hdr.iter().all(|c| *c == 0) {
        return Ok(None);
    }
    let bad = |msg: &str| -> Result<Option<TarHeader>, String> {
        if strict {
            Err(msg.to_string())
        } else {
            Ok(None)
        }
    };
    let stored = match tar_number(hdr, 148, 156) {
        Ok(n) => n,
        Err(_) => return bad("invalid header"),
    };
    // the checksum, unsigned and signed (some tars sum signed chars)
    let unsigned: u64 = hdr[..148]
        .iter()
        .chain(&hdr[156..])
        .map(|c| *c as u64)
        .sum::<u64>()
        + 256;
    let signed: i64 = hdr[..148]
        .iter()
        .chain(&hdr[156..])
        .map(|c| *c as i8 as i64)
        .sum::<i64>()
        + 256;
    if stored as u64 != unsigned && stored != signed {
        return bad("bad checksum");
    }
    // every number field parses, as tarfile's frombuf requires
    for (start, end) in [
        (100, 108),
        (108, 116),
        (116, 124),
        (124, 136),
        (136, 148),
        (329, 337),
        (337, 345),
    ] {
        if tar_number(hdr, start, end).is_err() {
            return bad("invalid header");
        }
    }
    let size = tar_number(hdr, 124, 136).unwrap_or(0);
    if size < 0 {
        return bad("invalid header");
    }
    let size = size as usize;
    let name = String::from_utf8_lossy(nts(&hdr[..100])).into_owned();
    let prefix = String::from_utf8_lossy(nts(&hdr[345..500])).into_owned();
    let mut typeflag = hdr[156];
    let gnu_type = matches!(typeflag, b'L' | b'K' | b'S');
    let mut name = if !prefix.is_empty() && !gnu_type {
        format!("{prefix}/{name}")
    } else {
        name
    };
    // an old v7 tar names a directory as a regular file with a
    // trailing slash: only AREGTYPE converts, and a '0' member
    // keeps its name
    if dircheck && typeflag == b'\0' && name.ends_with('/') {
        typeflag = b'5';
    }
    if typeflag == b'5' {
        name = name.trim_end_matches('/').to_string();
    }
    // a GNU sparse member's header holds its structs
    let sparse = if typeflag == b'S' {
        match sparse_header(hdr) {
            Ok(s) => Some(s),
            Err(_) => return bad("invalid header"),
        }
    } else {
        None
    };
    let data_start = pos + 512;
    let data_end = data_start.saturating_add(size);
    Ok(Some(TarHeader {
        name,
        size,
        typeflag,
        data_start,
        data_end,
        sparse,
    }))
}

/// The underscores Python's int() allows in a number literal:
/// single underscores between digits only. The digits without
/// them, or None when one is misplaced.
fn strip_underscores(text: &str) -> Option<String> {
    if !text.contains('_') {
        return Some(text.to_string());
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    for (i, &c) in chars.iter().enumerate() {
        if c == '_' {
            if i == 0
                || i + 1 >= chars.len()
                || !chars[i - 1].is_ascii_alphanumeric()
                || !chars[i + 1].is_ascii_alphanumeric()
            {
                return None;
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// A tar number field: base-256 when the first byte is 0x80
/// or 0xFF, else octal, whitespace-trimmed; empty is zero.
fn tar_number(hdr: &[u8], start: usize, end: usize) -> Result<i64, ()> {
    let field = &hdr[start..end];
    if field.is_empty() {
        return Ok(0);
    }
    if field[0] == 0x80 || field[0] == 0xFF {
        let mut n: i64 = 0;
        for &byte in &field[1..] {
            n = n
                .checked_mul(256)
                .and_then(|v| v.checked_add(byte as i64))
                .ok_or(())?;
        }
        if field[0] == 0xFF {
            let max = 256i64.checked_pow((field.len() - 1) as u32).ok_or(())?;
            n = -(max - n);
        }
        return Ok(n);
    }
    let text = std::str::from_utf8(field).map_err(|_| ())?;
    // tarfile's nti: the bytes before the first NUL, whitespace-trimmed
    let text = text.split('\0').next().unwrap_or("").trim();
    if text.is_empty() {
        return Ok(0);
    }
    let text = strip_underscores(text).ok_or(())?;
    i64::from_str_radix(&text, 8).map_err(|_| ())
}

/// The bytes of `field` up to the first NUL.
fn nts(field: &[u8]) -> &[u8] {
    match field.iter().position(|c| *c == 0) {
        Some(i) => &field[..i],
        None => field,
    }
}

/// A newc cpio hex field: whitespace-trimmed hex digits.
fn cpio_hex(field: &[u8]) -> Result<usize, String> {
    let text = std::str::from_utf8(field).map_err(|_| "not a newc cpio header".to_string())?;
    let text = text.trim();
    if text.is_empty() {
        return Err("not a newc cpio header".to_string());
    }
    let text = strip_underscores(text).ok_or_else(|| "not a newc cpio header".to_string())?;
    usize::from_str_radix(&text, 16).map_err(|_| "not a newc cpio header".to_string())
}

/// A cpio entry: (name, body, declared size).
type CpioEntry = Result<(String, Vec<u8>, usize), String>;

/// (name, size, body) of each regular file in a newc cpio
/// stream, in order; a body not read to its end is still
/// yielded, and the next entry then reports the truncation.
/// A name over 4 KiB is never read unbounded.
struct CpioIter<'a> {
    bytes: &'a [u8],
    pos: usize,
    done: bool,
}

impl<'a> CpioIter<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        CpioIter {
            bytes,
            pos: 0,
            done: false,
        }
    }

    /// The next regular file, or an error, or None at the
    /// TRAILER!!! entry.
    fn next_entry(&mut self) -> Option<CpioEntry> {
        loop {
            if self.done {
                return None;
            }
            let Some(hdr) = self.bytes.get(self.pos..self.pos + 110) else {
                self.done = true;
                return Some(Err("truncated cpio header".to_string()));
            };
            if hdr.len() < 110 {
                self.done = true;
                return Some(Err("truncated cpio header".to_string()));
            }
            if &hdr[..6] != b"070701" && &hdr[..6] != b"070702" {
                self.done = true;
                return Some(Err("not a newc cpio header".to_string()));
            }
            let (mode, size, nsize) = match (
                cpio_hex(&hdr[14..22]),
                cpio_hex(&hdr[54..62]),
                cpio_hex(&hdr[94..102]),
            ) {
                (Ok(mode), Ok(size), Ok(nsize)) => (mode, size, nsize),
                _ => {
                    self.done = true;
                    return Some(Err("not a newc cpio header".to_string()));
                }
            };
            if nsize > HEAD {
                self.done = true;
                return Some(Err(format!("a cpio name of {nsize} bytes")));
            }
            let name_start = self.pos + 110;
            let name_end = name_start.saturating_add(nsize);
            let name_bytes = self.bytes.get(name_start..name_end).unwrap_or(&[]);
            let name_len = name_bytes
                .iter()
                .rposition(|c| *c != 0)
                .map_or(0, |p| p + 1);
            let name = String::from_utf8_lossy(&name_bytes[..name_len]).into_owned();
            let body_start = name_end + (4 - (110 + nsize) % 4) % 4;
            let body_end = body_start.saturating_add(size);
            let body = if body_start >= self.bytes.len() {
                Vec::new()
            } else {
                self.bytes[body_start..body_end.min(self.bytes.len())].to_vec()
            };
            self.pos = body_end + (4 - size % 4) % 4;
            if name == "TRAILER!!!" {
                self.done = true;
                return None;
            }
            if mode & 0o170000 == 0o100000 {
                return Some(Ok((name, body, size)));
            }
        }
    }
}

/// One zip central-directory entry.
#[derive(Debug, Clone)]
struct ZipEntry {
    /// The member's name as the scan reports it: the Unicode
    /// Path extra field (0x7075) replaces it when it applies.
    name: String,
    /// The name as the central directory holds it: the local
    /// header comparison and the overlap error use this one,
    /// as zipfile's `orig_filename` does.
    orig_name: String,
    method: u16,
    flags: u16,
    crc: u32,
    comp_size: u64,
    size: u64,
    offset: u64,
    /// Where the next member's local header stands (or the
    /// central directory for the last): a member whose data
    /// runs past it overlaps the next entry.
    end_offset: u64,
}

/// What reading one zip member failed with: an unsupported
/// method, an encrypted member, or a read failure.
enum ZipMemberError {
    UnsupportedMethod,
    Encrypted,
    Bad(String),
}

/// The zip64 end record for the archive whose end record
/// stands at `eocd`: (central directory size, central
/// directory offset, the file position of the record after
/// the central directory). None when no zip64 locator stands
/// before the end record — the end record's own values stand,
/// as zipfile's _EndRecData64 does when the locator is absent.
fn read_zip64_end(bytes: &[u8], eocd: usize) -> Result<Option<(u64, u64, u64)>, String> {
    let Some(locator) = eocd.checked_sub(20) else {
        return Ok(None);
    };
    if bytes.get(locator..locator + 4) != Some(b"PK\x06\x07".as_slice()) {
        return Ok(None);
    }
    let diskno = u32le(bytes, locator + 4).ok_or("File is not a zip file")?;
    let reloff = u64le(bytes, locator + 8).ok_or("File is not a zip file")?;
    let disks = u32le(bytes, locator + 16).ok_or("File is not a zip file")?;
    if diskno != 0 || disks > 1 {
        return Err("zipfiles that span multiple disks are not supported".to_string());
    }
    // the position the zip64 end record would stand at without
    // prepended data
    let Some(offset) = eocd.checked_sub(76) else {
        return Err("Corrupt zip64 end of central directory locator".to_string());
    };
    if reloff > offset as u64 {
        return Err("Corrupt zip64 end of central directory locator".to_string());
    }
    // the record itself: at its locator offset, or at the
    // position the end record implies when data is prepended
    let mut record_pos = reloff as usize;
    let mut extrasz = offset as u64 - reloff;
    let at_reloff = bytes
        .get(record_pos..record_pos + 4)
        .is_some_and(|r| r == b"PK\x06\x06");
    if !at_reloff && reloff != offset as u64 {
        record_pos = offset;
        extrasz = 0;
    }
    let record = bytes
        .get(record_pos..record_pos + 56)
        .ok_or("Zip64 end of central directory record not found")?;
    if record.get(..4) != Some(b"PK\x06\x06".as_slice()) {
        return Err("Zip64 end of central directory record not found".to_string());
    }
    let dirsize = u64le(record, 40).ok_or("Corrupt zip64 end of central directory record")?;
    let diroffset = u64le(record, 48).ok_or("Corrupt zip64 end of central directory record")?;
    let record_size = u64le(record, 4).ok_or("Corrupt zip64 end of central directory record")?;
    if diroffset.saturating_add(dirsize) != reloff || record_size.saturating_add(12) != 56 + extrasz
    {
        return Err("Corrupt zip64 end of central directory record".to_string());
    }
    Ok(Some((dirsize, diroffset, record_pos as u64)))
}

/// The extra fields of a central directory entry: check each
/// field's length against what is left, and read the zip64
/// values the 0xFFFFFFFF sentinels stand for, in order.
/// (compressed size, size, local header offset).
fn cd_extra(
    extra: &[u8],
    comp_size: u64,
    size: u64,
    offset: u64,
    filename_crc: u32,
) -> Result<(u64, u64, u64, Option<String>), String> {
    let mut comp_size = comp_size;
    let mut size = size;
    let mut offset = offset;
    let mut unicode_name: Option<String> = None;
    let mut p = 0usize;
    while p + 4 <= extra.len() {
        let tag = u16le(extra, p).unwrap_or(0);
        let len = u16le(extra, p + 2).unwrap_or(0) as usize;
        if len + 4 > extra.len() - p {
            return Err(format!("Corrupt extra field {tag:04x} (size={len})"));
        }
        if tag == 0x0001 {
            let field_end = p + 4 + len;
            let mut q = p + 4;
            if size == 0xFFFFFFFF {
                if q + 8 > field_end {
                    return Err("Corrupt zip64 extra field. File size not found.".to_string());
                }
                size = u64le(extra, q).unwrap_or(0);
                q += 8;
            }
            if comp_size == 0xFFFFFFFF {
                if q + 8 > field_end {
                    return Err("Corrupt zip64 extra field. Compress size not found.".to_string());
                }
                comp_size = u64le(extra, q).unwrap_or(0);
                q += 8;
            }
            if offset == 0xFFFFFFFF {
                if q + 8 > field_end {
                    return Err("Corrupt zip64 extra field. Header offset not found.".to_string());
                }
                offset = u64le(extra, q).unwrap_or(0);
            }
        } else if tag == 0x7075 {
            // Unicode Path Extra Field: version 1 and the
            // directory name's CRC replace the member's name
            let field = &extra[p + 4..p + 4 + len];
            if field.len() < 5 {
                return Err("Corrupt unicode path extra field (0x7075)".to_string());
            }
            let version = field[0];
            let name_crc = u32::from_le_bytes([field[1], field[2], field[3], field[4]]);
            if version == 1 && name_crc == filename_crc {
                match std::str::from_utf8(&field[5..]) {
                    Ok(decoded) => {
                        if !decoded.is_empty() {
                            // zipfile terminates the name at the
                            // first NUL byte and keeps the rest
                            unicode_name =
                                Some(decoded.split('\0').next().unwrap_or("").to_string());
                        }
                    }
                    Err(_) => {
                        return Err(
                            "Corrupt unicode path extra field (0x7075): invalid utf-8 bytes"
                                .to_string(),
                        );
                    }
                }
            }
        }
        p += 4 + len;
    }
    Ok((comp_size, size, offset, unicode_name))
}

/// A byte slice as Python's repr of it: b'...' with the
/// escapes a zip error message shows for a local file name.
fn bytes_repr(bytes: &[u8]) -> String {
    let mut out = String::from("b'");
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'\'' => out.push_str("\\'"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push('\'');
    out
}

/// Read the zip archive `bytes`: its central directory, in
/// order. A bad end record, a bad central directory, or a
/// version the reader does not know is an archive error.
fn read_zip(bytes: &[u8]) -> Result<Vec<ZipEntry>, String> {
    // the end record: the last one in the last 64 KiB + 22 bytes
    let search_from = bytes.len().saturating_sub(65558);
    let eocd = find(bytes, b"PK\x05\x06", search_from).map(|i| {
        // the last occurrence, as zipfile's rfind
        let mut last = i;
        while let Some(next) = find(bytes, b"PK\x05\x06", last + 1) {
            last = next;
        }
        last
    });
    let Some(eocd) = eocd else {
        return Err("File is not a zip file".to_string());
    };
    if eocd + 22 > bytes.len() {
        return Err("File is not a zip file".to_string());
    }
    let total = u16le(bytes, eocd + 10).ok_or("File is not a zip file")? as u64;
    let mut cd_size = u32le(bytes, eocd + 12).ok_or("File is not a zip file")? as u64;
    let mut cd_offset = u32le(bytes, eocd + 16).ok_or("File is not a zip file")? as u64;
    // the record after the central directory: the end record
    // itself, or the zip64 end record when one stands
    let mut cd_end = eocd as u64;
    if total == 0xFFFF || cd_size == 0xFFFFFFFF || cd_offset == 0xFFFFFFFF {
        if let Some((size, offset, end)) = read_zip64_end(bytes, eocd)? {
            cd_size = size;
            cd_offset = offset;
            cd_end = end;
        }
    }
    // the prepended-data adjustment: a zip concatenated to
    // another file reads its central directory and members
    // that much further in
    let concat = cd_end as i64 - cd_size as i64 - cd_offset as i64;
    let cd_start = cd_offset as i64 + concat;
    if cd_start < 0 {
        return Err("Bad offset for central directory".to_string());
    }
    let cd_start = cd_start as usize;
    let cd = bytes
        .get(cd_start..cd_start.saturating_add(cd_size as usize))
        .unwrap_or(&[]);
    // the central directory, by bytes consumed, as zipfile
    // reads it — not by the end record's entry count
    let mut entries = Vec::new();
    let mut pos = 0usize;
    let mut consumed = 0u64;
    while consumed < cd_size {
        let hdr = cd.get(pos..pos + 46).ok_or("Truncated central directory")?;
        if hdr.get(..4) != Some(b"PK\x01\x02".as_slice()) {
            return Err("Bad magic number for central directory".to_string());
        }
        let extract_version = u16le(hdr, 6).ok_or("Bad magic number for central directory")?;
        if extract_version > 63 {
            return Err(format!(
                "zip file version {:.1}",
                extract_version as f64 / 10.0
            ));
        }
        let flags = u16le(hdr, 8).ok_or("Bad magic number for central directory")?;
        let method = u16le(hdr, 10).ok_or("Bad magic number for central directory")?;
        let crc = u32le(hdr, 16).ok_or("Bad magic number for central directory")?;
        let comp_size = u32le(hdr, 20).ok_or("Bad magic number for central directory")? as u64;
        let size = u32le(hdr, 24).ok_or("Bad magic number for central directory")? as u64;
        let name_len = u16le(hdr, 28).ok_or("Bad magic number for central directory")? as usize;
        let extra_len = u16le(hdr, 30).ok_or("Bad magic number for central directory")? as usize;
        let comment_len = u16le(hdr, 32).ok_or("Bad magic number for central directory")? as usize;
        let offset = u32le(hdr, 42).ok_or("Bad magic number for central directory")? as u64;
        let name_start = pos + 46;
        let name_end = name_start.saturating_add(name_len).min(cd.len());
        let extra_start = name_end;
        let extra_end = extra_start.saturating_add(extra_len).min(cd.len());
        let name_bytes = cd.get(name_start..name_end).unwrap_or(&[]);
        let orig_name = String::from_utf8_lossy(name_bytes).into_owned();
        let (comp_size, size, offset, unicode_name) = cd_extra(
            cd.get(extra_start..extra_end).unwrap_or(&[]),
            comp_size,
            size,
            offset,
            crc32(name_bytes),
        )?;
        let offset = (offset as i64).saturating_add(concat).max(0) as u64;
        entries.push(ZipEntry {
            name: unicode_name.unwrap_or_else(|| orig_name.clone()),
            orig_name,
            method,
            flags,
            crc,
            comp_size,
            size,
            offset,
            end_offset: 0,
        });
        consumed += (46 + name_len + extra_len + comment_len) as u64;
        pos += 46 + name_len + extra_len + comment_len;
    }
    // each member's end is the next member's local header, or
    // the central directory for the last, by header offset
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(entries[i].offset));
    let mut end = cd_start as u64;
    for &i in &order {
        entries[i].end_offset = end;
        end = entries[i].offset;
    }
    Ok(entries)
}

/// Read one zip member's bytes: stored verbatim, or inflated
/// and checked against the central directory's CRC. The
/// checks run in zipfile's open order: the local header, the
/// patched-data and strong-encryption flags, the local name
/// against the directory's, the overlap with the next entry,
/// then the encryption flag. The decompressed output is cut
/// to the declared size, as zipfile truncates to what is left
/// to read.
fn read_zip_member(bytes: &[u8], entry: &ZipEntry) -> Result<Vec<u8>, ZipMemberError> {
    let offset = entry.offset as usize;
    let local = bytes.get(offset..).unwrap_or(&[]);
    if local.len() < 30 {
        return Err(ZipMemberError::Bad("Truncated file header".to_string()));
    }
    let local = &local[..30];
    if local.get(..4) != Some(b"PK\x03\x04".as_slice()) {
        return Err(ZipMemberError::Bad(
            "Bad magic number for file header".to_string(),
        ));
    }
    let name_len = u16le(local, 26)
        .ok_or_else(|| ZipMemberError::Bad("Bad magic number for file header".to_string()))?
        as usize;
    let extra_len = u16le(local, 28)
        .ok_or_else(|| ZipMemberError::Bad("Bad magic number for file header".to_string()))?
        as usize;
    let name_start = offset + 30;
    let name_end = name_start.saturating_add(name_len);
    let local_name = bytes.get(name_start..name_end).unwrap_or(&[]);
    let data_start = name_end.saturating_add(extra_len);
    // a compressed patched-data or strongly encrypted member
    // is not readable, as zipfile's open refuses it
    if entry.flags & 0x20 != 0 || entry.flags & 0x40 != 0 {
        return Err(ZipMemberError::UnsupportedMethod);
    }
    // the local header's name must be the directory's, as
    // zipfile compares it against `orig_filename`
    if String::from_utf8_lossy(local_name) != entry.orig_name {
        return Err(ZipMemberError::Bad(format!(
            "File name in directory '{}' and header {} differ.",
            entry.orig_name,
            bytes_repr(local_name)
        )));
    }
    // the member's data must not run into the next entry
    if data_start as u64 + entry.comp_size > entry.end_offset {
        return Err(ZipMemberError::Bad(format!(
            "Overlapped entries: '{}' (possible zip bomb)",
            entry.orig_name
        )));
    }
    if entry.flags & 1 != 0 {
        return Err(ZipMemberError::Encrypted);
    }
    let data_end = data_start.saturating_add(entry.comp_size as usize);
    let data = if data_start >= bytes.len() {
        &[][..]
    } else {
        &bytes[data_start..data_end.min(bytes.len())]
    };
    if data.len() != entry.comp_size as usize {
        // a short member fails the CRC check, as zipfile reads it
        return Err(ZipMemberError::Bad(format!(
            "Bad CRC-32 for file '{}'",
            entry.name
        )));
    }
    let decoded = match entry.method {
        0 => data.to_vec(),
        8 => match inflate(data) {
            Ok((out, _)) => out,
            Err(e) => return Err(ZipMemberError::Bad(e.0)),
        },
        _ => return Err(ZipMemberError::UnsupportedMethod),
    };
    // zipfile cuts the output to the declared size and checks
    // the CRC of what it read, not the length
    let mut decoded = decoded;
    decoded.truncate(entry.size as usize);
    if crc32(&decoded) != entry.crc {
        return Err(ZipMemberError::Bad(format!(
            "Bad CRC-32 for file '{}'",
            entry.name
        )));
    }
    Ok(decoded)
}

/// fnmatch.fnmatchcase: `*` spans `/`, `?` one character,
/// `[...]` a class (with ranges, `!` negation, a `]` first
/// being a member); the whole string must match. The script
/// has no regex crate to lean on, so this is a memoised
/// recursive matcher over the pattern and name, one character
/// at a time — `?` matches one Unicode character, not one byte.
pub fn fnmatch(pattern: &str, name: &str) -> bool {
    fn inner(p: &[char], s: &[char], memo: &mut HashMap<(usize, usize), bool>) -> bool {
        if let Some(&v) = memo.get(&(p.len(), s.len())) {
            return v;
        }
        let result = if p.is_empty() {
            s.is_empty()
        } else if p[0] == '*' {
            let mut p2 = p;
            while p2.first() == Some(&'*') {
                p2 = &p2[1..];
            }
            (0..=s.len()).any(|i| inner(p2, &s[i..], memo))
        } else if s.is_empty() {
            false
        } else if p[0] == '?' {
            inner(&p[1..], &s[1..], memo)
        } else if p[0] == '[' {
            match class_match(p, s[0]) {
                Some((matched, consumed)) => matched && inner(&p[consumed..], &s[1..], memo),
                // an unterminated class is a literal '['
                None => p[0] == s[0] && inner(&p[1..], &s[1..], memo),
            }
        } else {
            p[0] == s[0] && inner(&p[1..], &s[1..], memo)
        };
        memo.insert((p.len(), s.len()), result);
        result
    }
    let p: Vec<char> = pattern.chars().collect();
    let s: Vec<char> = name.chars().collect();
    inner(&p, &s, &mut HashMap::new())
}

/// Whether `c` matches the `[...]` class `p` starts, and how
/// many characters the class takes; None when the class never
/// closes. A `]` first is a member, a `-` between two
/// characters a range, a leading or trailing `-` a member.
fn class_match(p: &[char], c: char) -> Option<(bool, usize)> {
    let mut i = 1;
    let negated = if i < p.len() && p[i] == '!' {
        i += 1;
        true
    } else {
        false
    };
    let mut items: Vec<(char, char)> = Vec::new();
    let mut first = true;
    while i < p.len() {
        if p[i] == ']' && !first {
            let matched = items.iter().any(|(lo, hi)| *lo <= c && c <= *hi);
            return Some((matched != negated, i + 1));
        }
        first = false;
        let lo = p[i];
        i += 1;
        if i < p.len() && p[i] == '-' && i + 1 < p.len() && p[i + 1] != ']' {
            items.push((lo, p[i + 1]));
            i += 2;
        } else {
            items.push((lo, lo));
        }
    }
    None
}

/// A test directory: tests/, testdata/, manual_tests/,
/// AUTOTEST/, autotests/, fixtures/, fuzz/corpus/, golden-*/,
/// examples/ and samples/ (an example's input data); a word,
/// so latest/ or googletest/ are not one.
const TEST_ALTS: [&str; 16] = [
    "tests",
    "test",
    "testing",
    "testdata",
    "test-data",
    "test_data",
    "autotests",
    "autotest",
    "fixtures",
    "fixture",
    "corpus",
    "golden",
    "examples",
    "example",
    "samples",
    "sample",
];

fn is_test_path(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for i in 0..=bytes.len() {
        if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
            continue;
        }
        let rest = &bytes[i..];
        for prefix in ["unit", ""] {
            let Some(after) = rest.strip_prefix(prefix.as_bytes()) else {
                continue;
            };
            for alt in TEST_ALTS {
                let Some(tail) = after.strip_prefix(alt.as_bytes()) else {
                    continue;
                };
                if tail.is_empty() || !tail[0].is_ascii_alphanumeric() {
                    return true;
                }
            }
        }
    }
    false
}

// --- the denial matcher -------------------------------------------------
//
// A why that says the build does not use the file: the build is
// what never invokes it ("this Linux build never invokes it",
// "not required by the build", "only the Android build invokes
// it", "unused"). What a real bootstrap says of a packaged
// predecessor or the installed package ("Factory's go does not
// run it", "not needed afterwards", "not used by anything the
// RPM installs") is no denial. The script states these as four
// regexes over the raw text; with no regex crate they are
// matched here as a small backtracking matcher over character
// positions, in the regexes' own order. A hyphenated word is
// one `[\w'-]+` word, a build word may start at any word
// boundary (so "build-time" counts for pattern B and "pre-build"
// does not when the build must follow a preposition), and a gap
// the regex writes as `\s+` must be whitespace only.
//
// The patterns (case-insensitive), from the script:
//   A: \b BUILD \s+ (?:\w+\s+)? NEG \s+ (?:\w+\s+)? VERB
//   B: \b (?:not|never) \s+ (?:\w+\s+){0,2}? VERB \s+
//      (?:by|in|during|at|for|when|while) \s+ BUILD \b
//   C: \bonly\s+(?:(?:the|its)\s+)?(?:[\w'-]+\s+){1,4}?build(?:s|ing)?\s+VERB
//   D: \bunused\b
// where BUILD is (?:(?:this|the|our|its)\s+)?(?:[\w'-]+\s+){0,4}?build(?:s|ing)?,
// NEG is (?:never|not|doesn't|didn't|won't|has\s+no), and VERB is
// (?:invok|use|using|run|ran|execut|call|load|need|requir|depend)\w*.
// A match is rescued when NOT_DENIAL matches at its end:
// [^.;]{0,40}?\b(?:afterwards|after\s+the\s+build|outside\s+the\s+build|
// at\s+run[\s-]?time|once\s+installed|by\s+the\s+(?:installed|shipped)\b).

/// Whether `c` is a regex `\w` character: a letter, a digit, or `_`.
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Whether `c` is a `[\w'-]` character.
fn is_wordish_char(c: char) -> bool {
    is_word_char(c) || c == '\'' || c == '-'
}

/// Whether `pos` is a regex `\b` word boundary in `text`.
fn is_boundary(text: &str, pos: usize) -> bool {
    let before = text[..pos].chars().last().is_some_and(is_word_char);
    let after = text[pos..].chars().next().is_some_and(is_word_char);
    before != after
}

/// The end of matching the ASCII word `word` case-insensitively at `pos`.
fn lit_at(text: &str, mut pos: usize, word: &str) -> Option<usize> {
    for expected in word.chars() {
        let c = text[pos..].chars().next()?;
        if c.to_ascii_lowercase() != expected {
            return None;
        }
        pos += c.len_utf8();
    }
    Some(pos)
}

/// The end of a `\s+` run at `pos`, or None when there is none.
fn ws_at(text: &str, pos: usize) -> Option<usize> {
    let mut at = pos;
    while let Some(c) = text[at..].chars().next() {
        if !c.is_whitespace() {
            break;
        }
        at += c.len_utf8();
    }
    if at == pos {
        None
    } else {
        Some(at)
    }
}

/// The end of a maximal `[\w'-]+` run at `pos`, or None when there is none.
fn wordish_at(text: &str, pos: usize) -> Option<usize> {
    let mut at = pos;
    while let Some(c) = text[at..].chars().next() {
        if !is_wordish_char(c) {
            break;
        }
        at += c.len_utf8();
    }
    if at == pos {
        None
    } else {
        Some(at)
    }
}

/// The end of a maximal `\w+` run at `pos`, or None when there is none.
fn word_at(text: &str, pos: usize) -> Option<usize> {
    let mut at = pos;
    while let Some(c) = text[at..].chars().next() {
        if !is_word_char(c) {
            break;
        }
        at += c.len_utf8();
    }
    if at == pos {
        None
    } else {
        Some(at)
    }
}

/// One `[\w'-]+\s+` word element at `pos`: the position after it.
fn word_element(text: &str, pos: usize) -> Option<usize> {
    let end = wordish_at(text, pos)?;
    ws_at(text, end)
}

/// One `\w+\s+` word element at `pos`: the position after it.
fn pure_word_element(text: &str, pos: usize) -> Option<usize> {
    let end = word_at(text, pos)?;
    ws_at(text, end)
}

/// The ends of a `_BUILD` phrase starting at `pos`, in the
/// regex's preference order: the determiner present first, then
/// absent; for each, the lazy word count 0..=4; for each, the
/// build-word suffix "s", "ing", then none.
fn build_ends(text: &str, pos: usize) -> Vec<usize> {
    let mut starts = vec![pos];
    for det in ["this", "the", "our", "its"] {
        if let Some(after) = lit_at(text, pos, det).and_then(|e| ws_at(text, e)) {
            starts.insert(0, after);
            break;
        }
    }
    let mut ends = Vec::new();
    for start in starts {
        let mut at = start;
        for _count in 0..=4 {
            if let Some(after_build) = lit_at(text, at, "build") {
                for suffix in ["s", "ing", ""] {
                    if let Some(end) = lit_at(text, after_build, suffix) {
                        if !ends.contains(&end) {
                            ends.push(end);
                        }
                    }
                }
            }
            match word_element(text, at) {
                Some(next) => at = next,
                None => break,
            }
        }
    }
    ends
}

const VERB_STEMS: [&str; 11] = [
    "invok", "use", "using", "run", "ran", "execut", "call", "load", "need", "requir", "depend",
];

/// The end of a `_VERB` at `pos`: a verb stem, then the rest of the word.
fn verb_end(text: &str, pos: usize) -> Option<usize> {
    if VERB_STEMS.iter().any(|s| lit_at(text, pos, s).is_some()) {
        word_at(text, pos)
    } else {
        None
    }
}

/// The end of a `_NEG` at `pos`: never, not, doesn't, didn't, won't, or "has no".
fn neg_end(text: &str, pos: usize) -> Option<usize> {
    for neg in ["never", "not", "doesn't", "didn't", "won't"] {
        if let Some(end) = lit_at(text, pos, neg) {
            return Some(end);
        }
    }
    let after_has = lit_at(text, pos, "has")?;
    let after_ws = ws_at(text, after_has)?;
    lit_at(text, after_ws, "no")
}

/// Pattern A at `start`: the build never/not invokes it.
fn match_a(text: &str, start: usize) -> Option<(usize, usize)> {
    if !is_boundary(text, start) {
        return None;
    }
    for build_end in build_ends(text, start) {
        let Some(after_ws) = ws_at(text, build_end) else {
            continue;
        };
        // the optional \w+ word, tried consuming first
        for consume in [true, false] {
            let at_neg = if consume {
                match pure_word_element(text, after_ws) {
                    Some(p) => p,
                    None => continue,
                }
            } else {
                after_ws
            };
            let Some(after_neg) = neg_end(text, at_neg) else {
                continue;
            };
            let Some(after_ws2) = ws_at(text, after_neg) else {
                continue;
            };
            for consume2 in [true, false] {
                let at_verb = if consume2 {
                    match pure_word_element(text, after_ws2) {
                        Some(p) => p,
                        None => continue,
                    }
                } else {
                    after_ws2
                };
                if let Some(end) = verb_end(text, at_verb) {
                    return Some((start, end));
                }
            }
        }
    }
    None
}

/// Pattern B at `start`: not/never invoked by/in/during the build.
fn match_b(text: &str, start: usize) -> Option<(usize, usize)> {
    if !is_boundary(text, start) {
        return None;
    }
    let after_not = lit_at(text, start, "not").or_else(|| lit_at(text, start, "never"))?;
    let after_ws = ws_at(text, after_not)?;
    for count in 0..=2 {
        let mut at = after_ws;
        let mut ok = true;
        for _ in 0..count {
            match pure_word_element(text, at) {
                Some(next) => at = next,
                None => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        let Some(verb) = verb_end(text, at) else {
            continue;
        };
        let Some(after_ws2) = ws_at(text, verb) else {
            continue;
        };
        let prep_end = ["by", "in", "during", "at", "for", "when", "while"]
            .iter()
            .find_map(|p| lit_at(text, after_ws2, p))?;
        let Some(after_ws3) = ws_at(text, prep_end) else {
            continue;
        };
        for build_end in build_ends(text, after_ws3) {
            if is_boundary(text, build_end) {
                return Some((start, build_end));
            }
        }
    }
    None
}

/// Pattern C at `start`: only the build invokes it.
fn match_c(text: &str, start: usize) -> Option<(usize, usize)> {
    if !is_boundary(text, start) {
        return None;
    }
    let after_only = lit_at(text, start, "only")?;
    let after_ws = ws_at(text, after_only)?;
    // the determiner, present first, then absent
    let mut starts = vec![after_ws];
    for det in ["the", "its"] {
        if let Some(after) = lit_at(text, after_ws, det).and_then(|e| ws_at(text, e)) {
            starts.insert(0, after);
            break;
        }
    }
    for word_start in starts {
        let mut at = word_start;
        for _count in 1..=4 {
            let Some(next) = word_element(text, at) else {
                break;
            };
            at = next;
            if let Some(after_build) = lit_at(text, at, "build") {
                for suffix in ["s", "ing", ""] {
                    if let Some(build_end) = lit_at(text, after_build, suffix) {
                        if let Some(after_ws2) = ws_at(text, build_end) {
                            if let Some(end) = verb_end(text, after_ws2) {
                                return Some((start, end));
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

/// Pattern D at `start`: a bare "unused".
fn match_d(text: &str, start: usize) -> Option<(usize, usize)> {
    if !is_boundary(text, start) {
        return None;
    }
    let end = lit_at(text, start, "unused")?;
    if is_boundary(text, end) {
        Some((start, end))
    } else {
        None
    }
}

/// Whether a rescue phrase matches at `pos`: the words in order,
/// whitespace between them, and a word boundary after the last one
/// when `trailing` holds.
fn phrase_at(text: &str, pos: usize, words: &[&str], trailing: bool) -> bool {
    let mut at = pos;
    for (n, word) in words.iter().enumerate() {
        if n > 0 {
            let Some(end) = ws_at(text, at) else {
                return false;
            };
            at = end;
        }
        let Some(end) = lit_at(text, at, word) else {
            return false;
        };
        at = end;
    }
    if trailing {
        is_boundary(text, at)
    } else {
        true
    }
}

/// Whether "at run time" (run time, runtime, run-time) matches at `pos`.
fn run_time_at(text: &str, pos: usize) -> bool {
    let Some(after_at) = lit_at(text, pos, "at") else {
        return false;
    };
    let Some(after_ws) = ws_at(text, after_at) else {
        return false;
    };
    let Some(after_run) = lit_at(text, after_ws, "run") else {
        return false;
    };
    // one whitespace or hyphen between run and time, or none
    let mut at = after_run;
    if let Some(c) = text[at..].chars().next() {
        if c.is_whitespace() || c == '-' {
            at += c.len_utf8();
        }
    }
    lit_at(text, at, "time").is_some()
}

/// Whether the denial ending at `end` is rescued: a phrase about
/// what follows the build or what ships, starting within 40
/// characters and no sentence boundary before it.
fn rescued(text: &str, end: usize) -> bool {
    // the [^.;]{0,40}? run: at most 40 chars, stopped by '.' or ';'
    let mut max = 0usize;
    let mut at = end;
    while max < 40 {
        match text[at..].chars().next() {
            Some(c) if c != '.' && c != ';' => {
                at += c.len_utf8();
                max += 1;
            }
            _ => break,
        }
    }
    let mut p = end;
    for _ in 0..=max {
        let boundary = p == 0 || !text[..p].chars().last().is_some_and(is_word_char);
        if boundary
            && (phrase_at(text, p, &["afterwards"], false)
                || phrase_at(text, p, &["after", "the", "build"], false)
                || phrase_at(text, p, &["outside", "the", "build"], false)
                || run_time_at(text, p)
                || phrase_at(text, p, &["once", "installed"], false)
                || phrase_at(text, p, &["by", "the", "installed"], true)
                || phrase_at(text, p, &["by", "the", "shipped"], true))
        {
            return true;
        }
        match text[p..].chars().next() {
            Some(c) => p += c.len_utf8(),
            None => break,
        }
    }
    false
}

/// The first phrase of `why` that says the build does not use
/// the file, or None.
pub fn denial(why: &str) -> Option<String> {
    let mut search_from = 0usize;
    let mut pos = 0usize;
    while pos <= why.len() {
        if pos >= search_from {
            let matched = match_a(why, pos)
                .or_else(|| match_b(why, pos))
                .or_else(|| match_c(why, pos))
                .or_else(|| match_d(why, pos));
            if let Some((mstart, mend)) = matched {
                if !rescued(why, mend) {
                    return Some(why[mstart..mend].to_string());
                }
                search_from = mend;
                pos = mend;
                continue;
            }
        }
        match why[pos..].chars().next() {
            Some(c) => pos += c.len_utf8(),
            None => break,
        }
    }
    None
}

/// What an exception line claims the hit is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Bootstrap,
    Firmware,
    TestData,
    OtherPlatform,
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Reason::Bootstrap => "bootstrap",
            Reason::Firmware => "firmware",
            Reason::TestData => "test-data",
            Reason::OtherPlatform => "other-platform",
        })
    }
}

/// One `# Source-Binary-Exception:` line: its glob, its kind,
/// its why, and where it stands (`spec:line: text`).
#[derive(Debug, Clone)]
pub struct Exception {
    pub glob: String,
    pub reason: Reason,
    pub why: String,
    pub where_: String,
}

/// One malformed exception line: the spec it stands in, and
/// the whole `MALFORMED` message.
#[derive(Debug, Clone)]
pub struct BadLine {
    pub spec: String,
    pub text: String,
}

/// The body of an exception line: its glob, its kind, its why.
/// The glob is a non-space run, `--`, the kind, `:`, the why.
fn parse_exception_body(body: &str) -> Option<(String, Reason, String)> {
    let rest = body.trim_start();
    let glob_end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
    if glob_end == 0 {
        return None;
    }
    let glob = rest[..glob_end].to_string();
    let rest = &rest[glob_end..];
    // \s+ then -- then \s+: one whitespace char, then the rest trimmed
    let rest = rest.strip_prefix(|c: char| c.is_whitespace())?.trim_start();
    let rest = rest.strip_prefix("--")?;
    let rest = rest.strip_prefix(|c: char| c.is_whitespace())?.trim_start();
    let (reason, rest) = rest
        .strip_prefix("bootstrap:")
        .map(|r| (Reason::Bootstrap, r))
        .or_else(|| {
            rest.strip_prefix("firmware:")
                .map(|r| (Reason::Firmware, r))
        })
        .or_else(|| {
            rest.strip_prefix("test-data:")
                .map(|r| (Reason::TestData, r))
        })
        .or_else(|| {
            rest.strip_prefix("other-platform:")
                .map(|r| (Reason::OtherPlatform, r))
        })?;
    let why = rest.trim_start();
    if why.is_empty() {
        return None;
    }
    Some((glob, reason, why.to_string()))
}

/// [(glob, reason, why, where)] from every spec in `specs`
/// (name, contents), in order, and the malformed lines.
pub fn parse_exceptions(specs: &[(String, String)]) -> (Vec<Exception>, Vec<BadLine>) {
    let mut out = Vec::new();
    let mut bad = Vec::new();
    for (spec, content) in specs {
        for (n, line) in content.lines().enumerate() {
            let Some(rest) = line.strip_prefix('#') else {
                continue;
            };
            let rest = rest.trim_start();
            let Some(body) = rest.strip_prefix("Source-Binary-Exception:") else {
                continue;
            };
            let where_ = format!("{spec}:{}: {}", n + 1, line.trim());
            let Some((glob, reason, why)) = parse_exception_body(body) else {
                bad.push(BadLine {
                    spec: spec.clone(),
                    text: format!(
                        "{where_}: want '<glob> -- bootstrap|firmware|test-data|other-platform: <why>'"
                    ),
                });
                continue;
            };
            // the directories the glob names inside its file, not the file itself
            let after_colon = match glob.split_once(':') {
                Some((_, rest)) => rest,
                None => glob.as_str(),
            };
            let dirs: Vec<&str> = after_colon
                .split(['/', '!'])
                .collect::<Vec<_>>()
                .split_last()
                .map(|(_, init)| init.to_vec())
                .unwrap_or_default();
            if reason == Reason::TestData && !dirs.iter().any(|d| is_test_path(d)) {
                bad.push(BadLine {
                    spec: spec.clone(),
                    text: format!(
                        "{where_}: test-data names a test fixture, and {glob} is not inside a test directory (tests/, testdata/, fixtures/, corpus/, golden/, examples/)"
                    ),
                });
            } else if reason == Reason::Bootstrap
                && why.split_whitespace().count() < BOOTSTRAP_WORDS
            {
                bad.push(BadLine {
                    spec: spec.clone(),
                    text: format!(
                        "{where_}: a bootstrap needs a why of {BOOTSTRAP_WORDS}+ words: what it builds, and why no packaged predecessor can"
                    ),
                });
            } else if reason == Reason::Bootstrap {
                if let Some(d) = denial(&why) {
                    bad.push(BadLine {
                        spec: spec.clone(),
                        text: format!(
                            "{where_}: a bootstrap is a toolchain the build runs, and this why says it does not ('{d}'): a file the build does not use is removed from the sources (the tarball repack or the _service exclude), or declared other-platform when it is for another OS or CPU"
                        ),
                    });
                } else {
                    out.push(Exception {
                        glob,
                        reason,
                        why,
                        where_,
                    });
                }
            } else if reason == Reason::OtherPlatform
                && (why.split_whitespace().count() < OTHER_WORDS || !platform_mentioned(&why))
            {
                bad.push(BadLine {
                    spec: spec.clone(),
                    text: format!(
                        "{where_}: other-platform needs a why of {OTHER_WORDS}+ words naming the platform the file is for (Windows, macOS, wasm, FreeBSD, ...)"
                    ),
                });
            } else {
                out.push(Exception {
                    glob,
                    reason,
                    why,
                    where_,
                });
            }
        }
    }
    (out, bad)
}

/// What the exception matching has seen so far: hits covered
/// per glob, globs that matched anything, the platforms an
/// other-platform glob covered, and the other-platform lines
/// that matched but did not hold, in first-refusal order.
#[derive(Debug, Default)]
pub struct MatchState {
    pub covered: BTreeMap<String, usize>,
    pub matched: HashSet<String>,
    pub plats: BTreeMap<String, BTreeSet<String>>,
    pub refused: Vec<(usize, Vec<String>)>,
}

/// One shipped payload file: (where, how, source path), how
/// being "is" (the file is the prebuilt) or "embeds" (it
/// carries the prebuilt's code).
pub type Shipped = (String, String, String);

/// The scan's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    Unknown,
    Red,
}

/// A checked directory: the verdict and everything the report
/// prints.
#[derive(Debug)]
pub struct Outcome {
    pub scanned: usize,
    pub members: usize,
    pub uncovered: Vec<(String, String)>,
    pub unknown: Vec<(String, String)>,
    pub malformed: Vec<String>,
    pub shipped: Vec<Shipped>,
    pub review: Vec<Shipped>,
    pub exceptions: Vec<Exception>,
    pub covered: BTreeMap<String, usize>,
    pub matched: HashSet<String>,
    pub plats: BTreeMap<String, BTreeSet<String>>,
    pub refused: Vec<(usize, Vec<String>)>,
    pub verdict: Verdict,
}

/// The first line matching `path` whose kind holds for it, and
/// the other-platform lines before it that matched but do not.
fn exception_for<'a>(
    exceptions: &'a [Exception],
    matched: &mut HashSet<String>,
    path: &str,
    plat: &str,
    k: &str,
) -> (Option<&'a Exception>, Vec<&'a Exception>) {
    let mut passed = Vec::new();
    for e in exceptions {
        if fnmatch(&e.glob, path) {
            matched.insert(e.glob.clone());
            if e.reason != Reason::OtherPlatform
                || !plat.is_empty()
                || !by_path(path, k, &e.why).is_empty()
            {
                return (Some(e), passed);
            }
            passed.push(e);
        }
    }
    (None, passed)
}

/// Whether `path` (of kind `what`, for platform `plat`) is
/// excepted, recording the coverage; an other-platform line
/// that matched but does not hold is recorded as refused.
fn excepted(
    exceptions: &[Exception],
    state: &mut MatchState,
    path: &str,
    what: &str,
    plat: &str,
) -> bool {
    let (e, passed) = exception_for(exceptions, &mut state.matched, path, plat, what);
    if let Some(e) = e {
        *state.covered.entry(e.glob.clone()).or_insert(0) += 1;
        if e.reason == Reason::OtherPlatform {
            let p = if !plat.is_empty() {
                plat.to_string()
            } else {
                by_path(path, what, &e.why)
            };
            state.plats.entry(e.glob.clone()).or_default().insert(p);
        }
        true
    } else {
        for x in passed {
            let idx = exceptions
                .iter()
                .position(|e| std::ptr::eq(e, x))
                .unwrap_or(0);
            match state.refused.iter_mut().find(|(i, _)| *i == idx) {
                Some((_, whats)) => whats.push(format!("{path} ({what})")),
                None => state.refused.push((idx, vec![format!("{path} ({what})")])),
            }
        }
        false
    }
}

/// Judge the scan's hits and unknowns against the exceptions:
/// the uncovered hits, the unknowns no exception names, and
/// the verdict. `state` may already carry matches from the
/// shipped check, which names exceptions before this runs.
pub fn evaluate(
    scan: &Scan,
    scanned: usize,
    exceptions: &[Exception],
    malformed: Vec<String>,
    shipped: Vec<Shipped>,
    review: Vec<Shipped>,
    mut state: MatchState,
) -> Outcome {
    let mut uncovered = Vec::new();
    for hit in &scan.hits {
        if !excepted(exceptions, &mut state, &hit.path, &hit.kind, &hit.platform) {
            uncovered.push((hit.path.clone(), hit.kind.clone()));
        }
    }
    // an exception may name what cannot be read too (a format-test corpus)
    let unknown: Vec<(String, String)> = scan
        .unknown
        .iter()
        .filter(|(p, _)| !excepted(exceptions, &mut state, p, "not readable", ""))
        .cloned()
        .collect();
    let mut malformed = malformed;
    for (idx, what) in &state.refused {
        let e = &exceptions[*idx];
        let more = if what.len() > 1 {
            format!(" and {} more", what.len() - 1)
        } else {
            String::new()
        };
        let neutral = if what.iter().any(|w| NEUTRAL.iter().any(|n| w.contains(n))) {
            "; Java or Dalvik bytecode holds by path: in a Gradle wrapper, or under a directory named for the platform the why names"
        } else {
            ""
        };
        malformed.push(format!(
            "{}: other-platform holds only for a file whose bytes show another OS or CPU, not {}{}: build it from source or unbundle it, or except it as bootstrap or test-data when it is one{}",
            e.where_, what[0], more, neutral
        ));
    }
    let verdict = if !uncovered.is_empty() || !malformed.is_empty() || !shipped.is_empty() {
        Verdict::Red
    } else if !unknown.is_empty() {
        Verdict::Unknown
    } else {
        Verdict::Ok
    };
    Outcome {
        scanned,
        members: scan.members,
        uncovered,
        unknown,
        malformed,
        shipped,
        review,
        exceptions: exceptions.to_vec(),
        covered: state.covered,
        matched: state.matched,
        plats: state.plats,
        refused: state.refused,
        verdict,
    }
}

/// A counter in most-common order: count descending, ties in
/// first-seen order.
fn most_common(
    pairs: &[(String, String)],
    key: impl Fn(&(String, String)) -> String,
) -> Vec<(String, usize)> {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for pair in pairs {
        let k = key(pair);
        match counts.iter_mut().find(|(c, _)| *c == k) {
            Some((_, n)) => *n += 1,
            None => counts.push((k, 1)),
        }
    }
    counts.sort_by_key(|a| std::cmp::Reverse(a.1));
    counts
}

/// The report lines, as the script prints them.
pub fn render(outcome: &Outcome, rpms: Option<&str>, all: bool) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "source-binaries: {} files, {} archive members scanned",
        outcome.scanned, outcome.members
    ));
    for line in &outcome.malformed {
        lines.push(format!("MALFORMED {line}"));
    }
    for (where_, how, src) in &outcome.shipped {
        lines.push(format!("SHIPPED {where_} {how} the prebuilt {src}"));
    }
    for (where_, _, src) in &outcome.review {
        lines.push(format!(
            "EMBEDS? {where_} shares code with the prebuilt {src}: the review decides whether it was linked or rebuilt"
        ));
    }
    let shown: Vec<(String, String)> = if all {
        outcome.uncovered.clone()
    } else {
        outcome.uncovered.iter().take(SHOW).cloned().collect()
    };
    for (path, k) in &shown {
        lines.push(format!("HIT {path}: {k}"));
    }
    if shown.len() < outcome.uncovered.len() {
        let kinds = most_common(&outcome.uncovered, |(_, k)| k.clone());
        let dirs = most_common(&outcome.uncovered, |(p, _)| {
            p.split('/').take(3).collect::<Vec<_>>().join("/")
        });
        lines.push(format!(
            "... first {} of {} (--all lists every one)",
            shown.len(),
            outcome.uncovered.len()
        ));
        lines.push(format!(
            "by kind: {}",
            kinds
                .iter()
                .map(|(k, n)| format!("{k} {n}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        lines.push(format!(
            "by directory: {}",
            dirs.iter()
                .take(8)
                .map(|(p, n)| format!("{p} {n}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let unknown_shown: Vec<(String, String)> = if all {
        outcome.unknown.clone()
    } else {
        outcome.unknown.iter().take(SHOW).cloned().collect()
    };
    for (path, why) in &unknown_shown {
        lines.push(format!("UNKNOWN {path}: {why}"));
    }
    if !all && outcome.unknown.len() > SHOW {
        lines.push(format!(
            "... first {SHOW} of {} UNKNOWN (--all lists every one)",
            outcome.unknown.len()
        ));
    }
    for e in &outcome.exceptions {
        let covered = outcome.covered.get(&e.glob).copied().unwrap_or(0);
        if covered > 0 {
            let on = match outcome.plats.get(&e.glob) {
                Some(p) if !p.is_empty() => {
                    format!(", for {}", p.iter().cloned().collect::<Vec<_>>().join(", "))
                }
                _ => String::new(),
            };
            lines.push(format!(
                "EXCEPTION {} ({}: {}): {} hit(s){}",
                e.glob, e.reason, e.why, covered, on
            ));
        } else if !outcome.matched.contains(&e.glob) {
            lines.push(format!("note: exception {} matches nothing", e.glob));
        } else if !outcome
            .refused
            .iter()
            .any(|(idx, _)| outcome.exceptions[*idx].glob == e.glob)
        {
            lines.push(format!(
                "note: exception {} holds for none it matches; other lines cover them",
                e.glob
            ));
        }
    }
    let boot: Vec<String> = outcome
        .exceptions
        .iter()
        .filter(|e| {
            e.reason == Reason::Bootstrap && outcome.covered.get(&e.glob).copied().unwrap_or(0) > 0
        })
        .map(|e| format!("{}: {}", e.glob, e.why))
        .collect();
    let tail = if boot.is_empty() {
        String::new()
    } else {
        format!(" (bootstrap: {})", boot.join("; "))
    };
    match outcome.verdict {
        Verdict::Red => {
            let mut what = Vec::new();
            if !outcome.uncovered.is_empty() {
                what.push(format!(
                    "{} prebuilt binaries in the sources outside the exceptions",
                    outcome.uncovered.len()
                ));
            }
            if !outcome.shipped.is_empty() {
                what.push(format!("{} shipped in the RPMs", outcome.shipped.len()));
            }
            if !outcome.malformed.is_empty() {
                what.push(format!(
                    "{} exception line(s) that do not hold",
                    outcome.malformed.len()
                ));
            }
            lines.push(format!("FIX: {FIX}"));
            lines.push(format!(
                "VERDICT: RED — {}{} (references/specfile-guidelines.md \"Spec file — general rules\")",
                what.join(", "),
                tail
            ));
        }
        Verdict::Unknown => {
            lines.push(format!(
                "VERDICT: UNKNOWN — {} file(s) could not be scanned completely{}",
                outcome.unknown.len(),
                tail
            ));
        }
        Verdict::Ok => {
            let n: usize = outcome.covered.values().sum();
            let mut checked = match rpms {
                Some(r) => format!(", {r} read for shipped ones"),
                None => String::new(),
            };
            if !outcome.review.is_empty() {
                checked += &format!(", {} EMBEDS? line(s) for the review", outcome.review.len());
            }
            lines.push(format!(
                "OK: no prebuilt binaries in the sources{}{}{}",
                if n > 0 {
                    format!(" outside the {n} excepted")
                } else {
                    String::new()
                },
                checked,
                tail
            ));
        }
    }
    lines
}

/// The top-level files of a directory: sorted, not hidden,
/// regular files, not symlinks.
fn top_level_files(dir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return names;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() || !kind.is_file() {
            continue;
        }
        names.push(name);
    }
    names.sort();
    names
}

/// Check a package directory: scan its files, judge the hits
/// against its specs, and with `--rpms` read the built RPMs
/// for shipped ones. Returns the outcome and the report lines.
pub fn check_directory(
    dir: &Path,
    rpms: Option<&Path>,
    tools: &ExternalTools,
    all: bool,
) -> Result<(Outcome, Vec<String>), String> {
    if !dir.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    if let Some(rpms) = rpms {
        if !rpms.is_dir() {
            return Err(format!("{} is not a directory", rpms.display()));
        }
    }
    let spec_names: Vec<String> = top_level_files(dir)
        .into_iter()
        .filter(|f| f.ends_with(".spec"))
        .collect();
    let mut spec_texts = Vec::new();
    for name in &spec_names {
        // a spec with a stray non-UTF-8 byte keeps its lines,
        // the way the script reads with errors="replace"
        let content = std::fs::read(dir.join(name))
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        spec_texts.push((name.clone(), content));
    }
    let (exceptions, bad) = parse_exceptions(&spec_texts);
    let mut scan = Scan::default();
    let mut scanned = 0usize;
    for name in top_level_files(dir) {
        scanned += 1;
        match std::fs::read(dir.join(&name)) {
            Ok(bytes) => {
                let s = scan_bytes(&name, &bytes, tools);
                scan.hits.extend(s.hits);
                scan.unknown.extend(s.unknown);
                scan.members += s.members;
            }
            Err(e) => {
                scan.unknown.push((name, format!("cannot read it: {e}")));
            }
        }
    }
    let mut state = MatchState::default();
    let mut shipped: Vec<Shipped> = Vec::new();
    let mut review: Vec<Shipped> = Vec::new();
    if let Some(rpmdir) = rpms {
        // a payload file with a source binary's bytes ships it; only firmware may ship
        let mut prebuilt: BTreeMap<String, String> = BTreeMap::new();
        let mut prints: BTreeMap<Vec<u8>, String> = BTreeMap::new();
        for hit in &scan.hits {
            let (e, _) = exception_for(
                &exceptions,
                &mut state.matched,
                &hit.path,
                &hit.platform,
                &hit.kind,
            );
            if !e.is_some_and(|e| e.reason == Reason::Firmware) {
                prebuilt
                    .entry(hit.sha256.clone())
                    .or_insert_with(|| hit.path.clone());
                if !hit.fingerprint.is_empty() {
                    if let Some(fp) = hex_to_bytes(&hit.fingerprint) {
                        prints.entry(fp).or_insert_with(|| hit.path.clone());
                    }
                }
            }
        }
        let (found, bad_rpms, count) = rpm_payloads(rpmdir, &prebuilt, &prints, tools);
        // A bootstrap's static library or object whose code a
        // shipped file carries may be the package's own build
        // of the same sources by the same compiler: the review
        // decides. A copy stays SHIPPED, and so does any other
        // library's code.
        let static_: HashSet<String> = scan
            .hits
            .iter()
            .filter(|h| {
                LINKABLE.iter().any(|l| h.kind.starts_with(l))
                    && exception_for(
                        &exceptions,
                        &mut state.matched,
                        &h.path,
                        &h.platform,
                        &h.kind,
                    )
                    .0
                    .is_some_and(|e| e.reason == Reason::Bootstrap)
            })
            .map(|h| h.path.clone())
            .collect();
        review = found
            .iter()
            .filter(|x| x.1 == "embeds" && static_.contains(&x.2))
            .cloned()
            .collect();
        shipped = found
            .iter()
            .filter(|x| !review.contains(x))
            .cloned()
            .collect();
        let bad_empty = bad_rpms.is_empty();
        scan.unknown.extend(bad_rpms);
        if count == 0 && bad_empty {
            scan.unknown.push((
                rpmdir.to_string_lossy().into_owned(),
                "no binary RPM to read".to_string(),
            ));
        }
    }
    let outcome = evaluate(
        &scan,
        scanned,
        &exceptions,
        bad.into_iter().map(|b| b.text).collect(),
        shipped,
        review,
        state,
    );
    let rpms_str = rpms.map(|r| r.to_string_lossy().into_owned());
    let lines = render(&outcome, rpms_str.as_deref(), all);
    Ok((outcome, lines))
}

fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        out.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?);
    }
    Some(out)
}

/// Every payload file of the binary RPMs in `rpmdir` against
/// the source hits: (shipped, unknown, rpms read). `prebuilt`
/// maps a hit's sha256 to its path, `prints` a fingerprint's
/// bytes to the hit's path.
pub fn rpm_payloads(
    rpmdir: &Path,
    prebuilt: &BTreeMap<String, String>,
    prints: &BTreeMap<Vec<u8>, String>,
    tools: &ExternalTools,
) -> (Vec<Shipped>, Vec<(String, String)>, usize) {
    let mut found: Vec<Shipped> = Vec::new();
    let mut unknown: Vec<(String, String)> = Vec::new();
    let mut rpms = 0usize;
    let overlap = prints.keys().map(|f| f.len()).max().unwrap_or(1) - 1;
    let names = rpm_names(rpmdir);
    let Some(tool) = tools.rpm2cpio.as_ref() else {
        unknown.push((
            rpmdir.to_string_lossy().into_owned(),
            "no rpm2cpio to read the RPMs".to_string(),
        ));
        return (found, unknown, 0);
    };
    for f in &names {
        let rpm_path = rpmdir.join(f);
        match run_rpm2cpio(tool, &rpm_path) {
            Ok((cpio_bytes, ok)) => {
                let (mut entries, error) =
                    cpio_payload_files(&cpio_bytes, prebuilt, prints, overlap, f);
                found.append(&mut entries);
                if let Some(e) = error {
                    unknown.push((f.clone(), format!("cannot read its payload: {e}")));
                }
                if !ok {
                    unknown.push((f.clone(), "rpm2cpio failed".to_string()));
                }
            }
            Err(e) => {
                unknown.push((f.clone(), format!("cannot read its payload: {e}")));
            }
        }
        rpms += 1;
    }
    (found, unknown, rpms)
}

/// The binary RPMs under `rpmdir`, relative paths sorted.
fn rpm_names(rpmdir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(rpmdir.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                stack.push((dir.join(&name), rel));
            } else if name.ends_with(".rpm")
                && !name.ends_with(".src.rpm")
                && !name.ends_with(".nosrc.rpm")
                && !name.contains("-debuginfo-")
                && !name.contains("-debugsource-")
            {
                names.push(rel);
            }
        }
    }
    names.sort();
    names
}

/// (shipped, error) of the cpio stream `bytes`: every payload
/// file against the source hits, and the first payload error,
/// after the files already read.
fn cpio_payload_files(
    bytes: &[u8],
    prebuilt: &BTreeMap<String, String>,
    prints: &BTreeMap<Vec<u8>, String>,
    overlap: usize,
    rpm_rel: &str,
) -> (Vec<Shipped>, Option<String>) {
    let mut found: Vec<Shipped> = Vec::new();
    let mut iter = CpioIter::new(bytes);
    let mut error = None;
    while let Some(entry) = iter.next_entry() {
        match entry {
            Ok((name, body, _)) => {
                let where_ = format!("{rpm_rel}:{name}");
                let sha = sha256_hex(&body);
                if let Some(src) = prebuilt.get(&sha) {
                    found.push((where_, "is".to_string(), src.clone()));
                } else {
                    // a fingerprint may span a 1 MiB chunk: keep
                    // the overlap of the window before it
                    let mut seen: BTreeSet<String> = BTreeSet::new();
                    let mut tail: Vec<u8> = Vec::new();
                    for chunk in body.chunks(1 << 20) {
                        let mut window = tail.clone();
                        window.extend_from_slice(chunk);
                        for (fp, src) in prints {
                            if !seen.contains(src) && find(&window, fp, 0).is_some() {
                                seen.insert(src.clone());
                            }
                        }
                        tail = if overlap > 0 {
                            window[window.len().saturating_sub(overlap)..].to_vec()
                        } else {
                            Vec::new()
                        };
                    }
                    for src in seen {
                        found.push((where_.clone(), "embeds".to_string(), src));
                    }
                }
            }
            Err(e) => {
                error = Some(e);
                break;
            }
        }
    }
    (found, error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// A scratch root, removed on drop.
    struct Work {
        root: PathBuf,
    }

    impl Work {
        fn new() -> Self {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let root = std::env::temp_dir()
                .join(format!("geectl-source-binaries-{n}-{}", std::process::id()));
            fs::create_dir_all(&root).unwrap();
            Work { root }
        }

        /// A fresh package directory with a bare spec.
        fn pkg(&self, name: &str) -> PathBuf {
            let dir = self.root.join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("p.spec"), "Name: p\n").unwrap();
            dir
        }

        fn write(&self, dir: &Path, name: &str, bytes: &[u8]) {
            fs::write(dir.join(name), bytes).unwrap();
        }

        fn except(&self, dir: &Path, line: &str) {
            let spec = dir.join("p.spec");
            let mut content = fs::read_to_string(&spec).unwrap();
            content.push_str(line);
            content.push('\n');
            fs::write(spec, content).unwrap();
        }
    }

    impl Drop for Work {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    /// Deterministic high-entropy bytes (an LCG's high bits).
    fn pseudo_random(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed;
        (0..len)
            .map(|_| {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (x >> 33) as u8
            })
            .collect()
    }

    /// Check a directory and join the report lines.
    fn check(
        dir: &Path,
        rpms: Option<&Path>,
        tools: &ExternalTools,
        all: bool,
    ) -> (Outcome, String) {
        let (outcome, lines) = check_directory(dir, rpms, tools, all).unwrap();
        (outcome, lines.join("\n"))
    }

    fn has(lines: &str, needle: &str) -> bool {
        lines.contains(needle)
    }

    // ---- fixture builders: binaries ----

    fn elf(machine: u16, osabi: u8, etype: u16, big: bool) -> Vec<u8> {
        let mut v = vec![0x7f, b'E', b'L', b'F', 2, if big { 2 } else { 1 }, 1, osabi];
        v.extend_from_slice(&[0; 8]);
        if big {
            v.extend_from_slice(&etype.to_be_bytes());
            v.extend_from_slice(&machine.to_be_bytes());
            v.extend_from_slice(&1u32.to_be_bytes());
        } else {
            v.extend_from_slice(&etype.to_le_bytes());
            v.extend_from_slice(&machine.to_le_bytes());
            v.extend_from_slice(&1u32.to_le_bytes());
        }
        v.extend_from_slice(&[0; 64]);
        v
    }

    /// The skill suite's loose ELF: no sections, no program headers.
    fn elf_loose() -> Vec<u8> {
        b"\x7fELF\x02\x01\x01\x00rest of a binary".to_vec()
    }

    /// A loose executable (e_type 2) with 10 KiB of code-like bytes
    /// past the header: its fingerprint is a lively window of them.
    fn elf_helper() -> Vec<u8> {
        let mut v = elf(62, 0, 2, false);
        v.truncate(18);
        v.extend_from_slice(&pseudo_random(7, 10_000));
        v
    }

    /// A minimal ELF64 with a real .text section of `text` bytes.
    fn elf_with_text(text: &[u8]) -> Vec<u8> {
        let shstrtab = b"\0.text\0.shstrtab\0";
        let text_off = 64usize;
        let shstr_off = text_off + text.len();
        let shoff = (shstr_off + shstrtab.len() + 7) & !7;
        let mut v = Vec::new();
        v.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        v.extend_from_slice(&2u16.to_le_bytes());
        v.extend_from_slice(&62u16.to_le_bytes());
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(&0u64.to_le_bytes());
        v.extend_from_slice(&0u64.to_le_bytes());
        v.extend_from_slice(&(shoff as u64).to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&64u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&64u16.to_le_bytes());
        v.extend_from_slice(&3u16.to_le_bytes());
        v.extend_from_slice(&2u16.to_le_bytes());
        debug_assert_eq!(v.len(), 64);
        v.extend_from_slice(text);
        v.extend_from_slice(shstrtab);
        v.resize(shoff, 0);
        let sh = |name: u32, ty: u32, flags: u64, off: u64, size: u64| {
            let mut s = Vec::new();
            s.extend_from_slice(&name.to_le_bytes());
            s.extend_from_slice(&ty.to_le_bytes());
            s.extend_from_slice(&flags.to_le_bytes());
            s.extend_from_slice(&0u64.to_le_bytes());
            s.extend_from_slice(&off.to_le_bytes());
            s.extend_from_slice(&size.to_le_bytes());
            s.extend_from_slice(&0u32.to_le_bytes());
            s.extend_from_slice(&0u32.to_le_bytes());
            s.extend_from_slice(&1u64.to_le_bytes());
            s.extend_from_slice(&0u64.to_le_bytes());
            s
        };
        v.extend_from_slice(&sh(0, 0, 0, 0, 0));
        v.extend_from_slice(&sh(1, 1, 0x6, text_off as u64, text.len() as u64));
        v.extend_from_slice(&sh(7, 3, 0, shstr_off as u64, shstrtab.len() as u64));
        v
    }

    fn coff(machine: u16, names: &[&[u8]], opt: u16) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&machine.to_le_bytes());
        v.extend_from_slice(&(names.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&opt.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        for n in names {
            let mut sec = vec![0u8; 40];
            let take = n.len().min(8);
            sec[..take].copy_from_slice(&n[..take]);
            v.extend_from_slice(&sec);
        }
        v.extend_from_slice(&[0; 64]);
        v
    }

    fn bigobj() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0xFFFFu16.to_le_bytes());
        v.extend_from_slice(&2u16.to_le_bytes());
        v.extend_from_slice(&0x8664u16.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&hex_to_bytes("c7a1bad1eebaa94baf20faf66aa4dcb8").unwrap());
        v.extend_from_slice(&[0; 64]);
        v
    }

    /// A COFF short import object (an MSVC import library member).
    fn short_import() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0xFFFFu16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0x8664u16.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&26u32.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(b"GetTickCount\0KERNEL32.dll\0");
        v
    }

    fn pe(subsystem: u16, clr: bool) -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[0..2].copy_from_slice(b"MZ");
        b[60..64].copy_from_slice(&128u32.to_le_bytes());
        b[128..132].copy_from_slice(b"PE\0\0");
        b[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
        b[134..136].copy_from_slice(&1u16.to_le_bytes());
        b[148..150].copy_from_slice(&240u16.to_le_bytes());
        b[152..154].copy_from_slice(&0x20Bu16.to_le_bytes());
        b[220..222].copy_from_slice(&subsystem.to_le_bytes());
        b[260..264].copy_from_slice(&16u32.to_le_bytes());
        if clr {
            b[376..380].copy_from_slice(&0x2008u32.to_le_bytes());
            b[380..384].copy_from_slice(&0x48u32.to_le_bytes());
        }
        b
    }

    fn macho() -> Vec<u8> {
        let mut v = b"\xcf\xfa\xed\xfe".to_vec();
        v.extend_from_slice(&0x0100000Cu32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&6u32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&[0; 64]);
        v
    }

    fn fat(slices: &[Vec<u8>]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&0xCAFEBABEu32.to_be_bytes());
        v.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        for (i, s) in slices.iter().enumerate() {
            v.extend_from_slice(&0x0100000Cu32.to_be_bytes());
            v.extend_from_slice(&0u32.to_be_bytes());
            v.extend_from_slice(&(4096 * (i + 1) as u32).to_be_bytes());
            v.extend_from_slice(&(s.len() as u32).to_be_bytes());
            v.extend_from_slice(&12u32.to_be_bytes());
        }
        v.resize(4096, 0);
        for s in slices {
            v.extend_from_slice(s);
            v.resize(v.len() + (4096 - s.len() % 4096) % 4096, 0);
        }
        v
    }

    fn ar(members: &[(&str, &[u8])], bsd: bool) -> Vec<u8> {
        let mut v = b"!<arch>\n".to_vec();
        for (name, data) in members {
            let (name, data) = if bsd {
                let mut n = name.as_bytes().to_vec();
                n.resize(n.len() + (4 - n.len() % 4), 0);
                let mut d = n.clone();
                d.extend_from_slice(data);
                (format!("#1/{}", n.len()), d)
            } else {
                (name.to_string(), data.to_vec())
            };
            let hdr = format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                name,
                "0",
                "0",
                "0",
                "644",
                data.len()
            );
            v.extend_from_slice(hdr.as_bytes());
            v.extend_from_slice(&data);
            if data.len() % 2 == 1 {
                v.push(b'\n');
            }
        }
        v
    }

    fn wasm_obj() -> Vec<u8> {
        let mut v = b"\0asm\x01\0\0\0".to_vec();
        v.extend_from_slice(b"\x02\x18\x01\x03env\x0f__linear_memory\x02\x00\x00");
        v.extend_from_slice(b"\0\x09\x07linking\x02");
        v
    }

    fn wasm_module() -> Vec<u8> {
        let mut v = b"\0asm\x01\0\0\0".to_vec();
        v.extend_from_slice(b"\x01\x04\x01\x60\0\0");
        v
    }

    fn dex() -> Vec<u8> {
        b"dex\n035\0dex body".to_vec()
    }

    fn java_class() -> Vec<u8> {
        b"\xca\xfe\xba\xbe\0\0\0\x34class body".to_vec()
    }

    // ---- fixture builders: archives ----

    /// gzip with stored DEFLATE blocks.
    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut v = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        let chunks: Vec<&[u8]> = data.chunks(65535).collect();
        let chunks = if chunks.is_empty() {
            vec![&[][..]]
        } else {
            chunks
        };
        for (i, chunk) in chunks.iter().enumerate() {
            v.push(if i + 1 == chunks.len() { 1 } else { 0 });
            v.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
            v.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
            v.extend_from_slice(chunk);
        }
        v.extend_from_slice(&crc32(data).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v
    }

    fn tar_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        tar_typed(
            &entries
                .iter()
                .map(|(n, d)| (*n, *d, b'0'))
                .collect::<Vec<_>>(),
        )
    }

    /// A tar of (name, data, typeflag) members.
    fn tar_typed(entries: &[(&str, &[u8], u8)]) -> Vec<u8> {
        let mut v = Vec::new();
        for (name, data, typeflag) in entries {
            let mut hdr = vec![0u8; 512];
            hdr[..name.len()].copy_from_slice(name.as_bytes());
            hdr[100..108].copy_from_slice(b"0000644\0");
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
            hdr[136..148].copy_from_slice(b"00000000000\0");
            hdr[148..156].copy_from_slice(b"        ");
            hdr[156] = *typeflag;
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let sum: u32 = hdr.iter().map(|c| *c as u32).sum();
            hdr[148..156].copy_from_slice(format!("{:06o}\0 ", sum).as_bytes());
            v.extend_from_slice(&hdr);
            v.extend_from_slice(data);
            v.resize(v.len() + (512 - data.len() % 512) % 512, 0);
        }
        v.extend_from_slice(&[0; 1024]);
        v
    }

    /// A GNU sparse tar member: one struct (0, data), not
    /// extended, original size the data's length.
    fn tar_sparse(name: &str, data: &[u8]) -> Vec<u8> {
        let mut hdr = vec![0u8; 512];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = b'S';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        // the sparse structs at 386: (0, len), then zeros
        hdr[386..398].copy_from_slice(format!("{:011o}\0", 0).as_bytes());
        hdr[398..410].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        hdr[482] = 0; // not extended
        hdr[483..495].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        let sum: u32 = hdr.iter().map(|c| *c as u32).sum();
        hdr[148..156].copy_from_slice(format!("{:06o}\0 ", sum).as_bytes());
        let mut v = hdr;
        v.extend_from_slice(data);
        v.resize(v.len() + (512 - data.len() % 512) % 512, 0);
        v.extend_from_slice(&[0; 1024]);
        v
    }

    /// A pax header member (typeflag `t`, usually 'x' or 'X')
    /// holding `%d %s=%s\n` records, followed by one member.
    fn tar_pax(t: u8, records: &[(&str, &str)], name: &str, data: &[u8]) -> Vec<u8> {
        let mut pax = Vec::new();
        for (k, val) in records {
            let body = format!("{k}={val}\n");
            let mut len = body.len() + 2;
            // the length field counts itself; grow it if it widens
            loop {
                let n = format!("{len} {body}");
                if n.len() == len {
                    pax.extend_from_slice(n.as_bytes());
                    break;
                }
                len = n.len();
            }
        }
        let mut v = tar_typed(&[("pax", &pax, t)]);
        // drop the trailing end blocks, append the member, re-end
        v.truncate(v.len() - 1024);
        v.extend_from_slice(&tar_typed(&[(name, data, b'0')]));
        v
    }

    fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        gzip_bytes(&tar_bytes(entries))
    }

    fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        zip_version(entries, 20)
    }

    /// A stored zip; `version` is both the local and the central
    /// extract version (99 is what zipfile refuses).
    fn zip_version(entries: &[(&str, &[u8])], version: u16) -> Vec<u8> {
        let mut v = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let offset = v.len() as u32;
            let crc = crc32(data);
            v.extend_from_slice(b"PK\x03\x04");
            v.extend_from_slice(&version.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&crc.to_le_bytes());
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(name.as_bytes());
            v.extend_from_slice(data);
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&version.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_offset = v.len() as u32;
        let cd_size = central.len() as u32;
        v.extend_from_slice(&central);
        v.extend_from_slice(b"PK\x05\x06");
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        v.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        v.extend_from_slice(&cd_size.to_le_bytes());
        v.extend_from_slice(&cd_offset.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v
    }

    /// A stored zip whose single member carries `extra` in its
    /// central directory entry (for a corrupt extra field).
    fn zip_cd_extra(name: &str, data: &[u8], extra: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        let crc = crc32(data);
        let offset = 0u32;
        v.extend_from_slice(b"PK\x03\x04");
        v.extend_from_slice(&20u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&crc.to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(name.as_bytes());
        v.extend_from_slice(data);
        let cd_offset = v.len() as u32;
        let mut central = Vec::new();
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
        central.extend_from_slice(extra);
        let cd_size = central.len() as u32;
        v.extend_from_slice(&central);
        v.extend_from_slice(b"PK\x05\x06");
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&1u16.to_le_bytes());
        v.extend_from_slice(&cd_size.to_le_bytes());
        v.extend_from_slice(&cd_offset.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v
    }

    /// A zip64 zip of stored members; `disk` is the locator's
    /// disk number (0 is well-formed, 1 spans disks).
    fn zip64_bytes(entries: &[(&str, &[u8])], disk: u32) -> Vec<u8> {
        let mut v = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let offset = v.len() as u64;
            let crc = crc32(data);
            v.extend_from_slice(b"PK\x03\x04");
            v.extend_from_slice(&45u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&crc.to_le_bytes());
            v.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes());
            v.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes());
            v.extend_from_slice(&(name.len() as u16).to_le_bytes());
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(name.as_bytes());
            // zip64 extra: uncompressed and compressed size
            v.extend_from_slice(&1u16.to_le_bytes());
            v.extend_from_slice(&16u16.to_le_bytes());
            v.extend_from_slice(&(data.len() as u64).to_le_bytes());
            v.extend_from_slice(&(data.len() as u64).to_le_bytes());
            v.extend_from_slice(data);
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&45u16.to_le_bytes());
            central.extend_from_slice(&45u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes());
            central.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&(offset as u32).to_le_bytes());
            central.extend_from_slice(name.as_bytes());
            central.extend_from_slice(&1u16.to_le_bytes());
            central.extend_from_slice(&16u16.to_le_bytes());
            central.extend_from_slice(&(data.len() as u64).to_le_bytes());
            central.extend_from_slice(&(data.len() as u64).to_le_bytes());
        }
        let cd_offset = v.len() as u64;
        let cd_size = central.len() as u64;
        v.extend_from_slice(&central);
        let eocd64_pos = v.len() as u64;
        v.extend_from_slice(b"PK\x06\x06");
        v.extend_from_slice(&44u64.to_le_bytes());
        v.extend_from_slice(&45u16.to_le_bytes());
        v.extend_from_slice(&45u16.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        v.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        v.extend_from_slice(&cd_size.to_le_bytes());
        v.extend_from_slice(&cd_offset.to_le_bytes());
        v.extend_from_slice(b"PK\x06\x07");
        v.extend_from_slice(&disk.to_le_bytes());
        v.extend_from_slice(&eocd64_pos.to_le_bytes());
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(b"PK\x05\x06");
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0xFFFFu16.to_le_bytes());
        v.extend_from_slice(&0xFFFFu16.to_le_bytes());
        v.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes());
        v.extend_from_slice(&0xFFFFFFFFu32.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v
    }

    fn cpio_entry(v: &mut Vec<u8>, name: &str, data: &[u8], mode: u32, ino: u32) {
        let n = name.len() + 1;
        let mut hdr = b"070701".to_vec();
        for f in [
            ino,
            mode,
            0,
            0,
            1,
            0,
            data.len() as u32,
            0,
            0,
            0,
            0,
            n as u32,
            0,
        ] {
            hdr.extend_from_slice(format!("{f:08x}").as_bytes());
        }
        v.extend_from_slice(&hdr);
        v.extend_from_slice(name.as_bytes());
        v.push(0);
        v.resize(v.len() + (4 - v.len() % 4) % 4, 0);
        v.extend_from_slice(data);
        v.resize(v.len() + (4 - v.len() % 4) % 4, 0);
    }

    fn cpio_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut v = Vec::new();
        for (i, (name, data)) in entries.iter().enumerate() {
            cpio_entry(&mut v, name, data, 0o100644, i as u32 + 1);
        }
        cpio_entry(&mut v, "TRAILER!!!", &[], 0, 0);
        v
    }

    /// A fake rpm2cpio: a script that cats a canned cpio stream,
    /// whatever RPM it is given. rpmbuild does not run on the Mac;
    /// the tool under test is geectl's payload reading, not rpm's.
    /// On Windows the fake is a `.cmd` file: a shell script is not
    /// executable there, and cmd's `type` stops at a Ctrl-Z byte, so
    /// the canned bytes are dumped with PowerShell instead.
    fn fake_rpm2cpio(work: &Work, cpio: &[u8]) -> ExternalTools {
        let canned = work.root.join("canned.cpio");
        fs::write(&canned, cpio).unwrap();
        #[cfg(unix)]
        let script = {
            let script = work.root.join("rpm2cpio");
            fs::write(&script, format!("#!/bin/sh\ncat {}\n", canned.display())).unwrap();
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
            script
        };
        #[cfg(windows)]
        let script = {
            let script = work.root.join("rpm2cpio.cmd");
            fs::write(
                &script,
                format!(
                    "@powershell -NoProfile -NonInteractive -Command \"$b=[System.IO.File]::ReadAllBytes('{}');[Console]::OpenStandardOutput().Write($b,0,$b.Length)\"\r\n",
                    canned.display()
                ),
            )
            .unwrap();
            script
        };
        ExternalTools {
            xz: None,
            zstd: None,
            bzip2: None,
            rpm2cpio: Some(script),
        }
    }

    const BOOT: &str =
        "the go compiler is written in go and needs a previous go build to compile itself";

    #[test]
    fn clean_text_and_tarball() {
        let work = Work::new();
        let d = work.pkg("clean");
        work.write(&d, "a.c", b"int main(void){return 0;}");
        work.write(
            &d,
            "p-1.0.tar.gz",
            &tar_gz(&[("./src/a.c", b"int main(void){return 0;}")]),
        );
        work.write(&d, "notes.txt", b"# MZ is not a PE without its header");
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Ok);
        assert!(has(&lines, "OK: no prebuilt binaries in the sources"));
    }

    #[test]
    fn loose_elf_is_a_hit() {
        let work = Work::new();
        let d = work.pkg("loose");
        work.write(&d, "esbuild", &elf_loose());
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT esbuild: ELF"));
    }

    #[test]
    fn tar_member_and_nested_tgz() {
        let work = Work::new();
        let d = work.pkg("tarball");
        let npm = tar_gz(&[
            ("package/addon.node", &elf_loose()),
            ("package/package.json", b"{}"),
        ]);
        work.write(
            &d,
            "vendor.tar.gz",
            &tar_gz(&[("./bin/go", &elf_loose()), ("./pkg.tgz", &npm)]),
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT vendor.tar.gz:./bin/go: ELF"));
        assert!(has(
            &lines,
            "HIT vendor.tar.gz:./pkg.tgz!package/addon.node: ELF"
        ));
    }

    #[test]
    fn compressed_tarballs_when_tools_exist() {
        let tools = ExternalTools::from_path();
        if tools.zstd.is_none() && tools.xz.is_none() {
            return;
        }
        let work = Work::new();
        let tar = tar_bytes(&[("./bin/go", &elf_loose())]);
        for (name, tool) in [("zstd", tools.zstd.as_ref()), ("xz", tools.xz.as_ref())] {
            let Some(tool) = tool else { continue };
            let out = std::process::Command::new(tool)
                .args(["-q", "-c"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut child = out;
            use std::io::Write;
            child.stdin.as_mut().unwrap().write_all(&tar).unwrap();
            let compressed = child.wait_with_output().unwrap().stdout;
            let d = work.pkg(&format!("c-{name}"));
            work.write(&d, &format!("v.tar.{name}"), &compressed);
            let (outcome, lines) = check(&d, None, &tools, false);
            assert_eq!(outcome.verdict, Verdict::Red);
            assert!(has(&lines, &format!("HIT v.tar.{name}:./bin/go: ELF")));
        }
    }

    #[test]
    fn zip_pe_member_and_mz_text() {
        let work = Work::new();
        let d = work.pkg("zip");
        work.write(
            &d,
            "tools.zip",
            &zip_bytes(&[
                ("win/tool.exe", &pe(3, false)),
                ("doc/mz.txt", b"MZ is only text here"),
            ]),
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT tools.zip:win/tool.exe: PE"));
        assert!(!has(&lines, "mz.txt"));
    }

    #[test]
    fn zip_bogus_version_is_unknown() {
        let work = Work::new();
        let bogus = zip_version(&[("a.txt", b"hello")], 99);
        let d = work.pkg("zipver-top");
        work.write(&d, "bogus.zip", &bogus);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(
            &lines,
            "UNKNOWN bogus.zip: cannot read the zip archive: zip file version 9.9"
        ));
        let d = work.pkg("zipver");
        work.write(&d, "v.tar.gz", &tar_gz(&[("bogus.zip", &bogus)]));
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(
            &lines,
            "UNKNOWN v.tar.gz:bogus.zip: cannot read the zip archive: zip file version 9.9"
        ));
    }

    /// A tar header's checksum, recomputed after patching a field.
    fn fix_tar_checksum(hdr: &mut [u8]) {
        hdr[148..156].copy_from_slice(b"        ");
        let sum: u32 = hdr.iter().map(|c| *c as u32).sum();
        hdr[148..156].copy_from_slice(format!("{:06o}\0 ", sum).as_bytes());
    }

    /// The offset of the central directory entry in a one-member zip.
    fn cd_at(zip: &[u8]) -> usize {
        zip.windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("a central directory entry")
    }

    #[test]
    fn tar_conttype_and_sparse_are_regular() {
        let work = Work::new();
        let d = work.pkg("tar7");
        let elf = elf_with_text(b"hello");
        work.write(
            &d,
            "v.tar",
            &tar_typed(&[("a.o", &elf, b'7'), ("b.o", &elf, b'0')]),
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT v.tar:a.o: ELF"));
        assert!(has(&lines, "HIT v.tar:b.o: ELF"));
        let d = work.pkg("tarsparse");
        work.write(&d, "v.tar", &tar_sparse("s.bin", &elf));
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT v.tar:s.bin: ELF"));
    }

    #[test]
    fn tar_longlink_eof_is_unknown() {
        let work = Work::new();
        let d = work.pkg("tark");
        // a 'K' member and then the archive ends: the next header is missing
        let mut v = tar_typed(&[("link", b"target.o", b'K')]);
        v.truncate(v.len() - 1024);
        work.write(&d, "v.tar", &v);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(
            &lines,
            "UNKNOWN v.tar: cannot read the tar archive: empty header"
        ));
    }

    #[test]
    fn tar_underscore_size_is_read() {
        let work = Work::new();
        let d = work.pkg("tarunder");
        let elf = elf_with_text(b"hello");
        let mut v = tar_bytes(&[("a.o", &elf[..8])]);
        // the size field, "000000001_0" (8), and a fresh checksum
        v[124..136].copy_from_slice(b"000000001_0\0");
        fix_tar_checksum(&mut v[..512]);
        work.write(&d, "v.tar", &v);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT v.tar:a.o: ELF"));
    }

    #[test]
    fn tar_zero_trailing_slash_keeps_its_name() {
        let work = Work::new();
        let d = work.pkg("tarslash");
        let elf = elf_with_text(b"hello");
        work.write(&d, "v.tar", &tar_bytes(&[("foo/", &elf)]));
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT v.tar:foo/: ELF"));
    }

    #[test]
    fn tar_solaris_x_is_a_pax_header() {
        let work = Work::new();
        let d = work.pkg("tarx");
        let elf = elf_with_text(b"hello");
        work.write(
            &d,
            "v.tar",
            &tar_pax(b'X', &[("path", "hidden.o")], "real.o", &elf),
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT v.tar:hidden.o: ELF"));
    }

    #[test]
    fn ar_underscore_size_keeps_the_platform() {
        let work = Work::new();
        let d = work.pkg("arunder");
        let member = coff(0x8664, &[b".text"], 0);
        let mut member = member;
        member.resize(100, 0);
        let mut v = ar(&[("lib.o", &member)], false);
        // the size field, "10_0" (100), space-padded
        v[8 + 48..8 + 58].copy_from_slice(b"10_0      ");
        work.write(&d, "lib.a", &v);
        work.except(
            &d,
            "# Source-Binary-Exception: lib.a -- other-platform: Windows objects the Linux build never uses",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Ok);
        assert!(has(&lines, "EXCEPTION lib.a (other-platform:"));
    }

    #[test]
    fn zip_concatenated_reads_the_second() {
        let work = Work::new();
        let d = work.pkg("zipconcat");
        let mut v = zip_bytes(&[("a.txt", b"hello")]);
        v.extend_from_slice(&zip_bytes(&[("b.exe", &pe(3, false))]));
        work.write(&d, "c.zip", &v);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT c.zip:b.exe: PE"));
    }

    #[test]
    fn zip_extra_field_overrun_is_unknown() {
        let work = Work::new();
        let d = work.pkg("zipextra");
        // tag 0x0002, declared length 100, only 2 bytes present
        let mut extra = Vec::new();
        extra.extend_from_slice(&2u16.to_le_bytes());
        extra.extend_from_slice(&100u16.to_le_bytes());
        extra.extend_from_slice(&[0, 0]);
        work.write(&d, "z.zip", &zip_cd_extra("a.exe", &pe(3, false), &extra));
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(
            &lines,
            "UNKNOWN z.zip: cannot read the zip archive: Corrupt extra field 0002 (size=100)"
        ));
    }

    #[test]
    fn zip_flag_bit5_is_unknown() {
        let work = Work::new();
        let d = work.pkg("zipbit5");
        let mut v = zip_bytes(&[("a.o", &elf_with_text(b"hello"))]);
        let cd = cd_at(&v);
        let flags = u16::from_le_bytes([v[cd + 8], v[cd + 9]]) | 0x20;
        v[cd + 8..cd + 10].copy_from_slice(&flags.to_le_bytes());
        work.write(&d, "z.zip", &v);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(
            &lines,
            "UNKNOWN z.zip:a.o: zip method 0 is not readable here"
        ));
    }

    #[test]
    fn zip_local_name_differs_is_unknown() {
        let work = Work::new();
        let d = work.pkg("zipname");
        let mut v = zip_bytes(&[("a.exe", &pe(3, false))]);
        v[30] = b'b'; // the local header names it b.exe
        work.write(&d, "z.zip", &v);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(
            &lines,
            "UNKNOWN z.zip:a.exe: cannot read this zip member: File name in directory 'a.exe' and header b'b.exe' differ."
        ));
    }

    #[test]
    fn zip_overlapped_entries_is_unknown() {
        let work = Work::new();
        let d = work.pkg("zipoverlap");
        let mut v = zip_bytes(&[("a.txt", b"hello")]);
        let cd = cd_at(&v);
        // the data runs 16 bytes into the central directory
        let comp_size = (cd - 35 + 16) as u32;
        v[cd + 20..cd + 24].copy_from_slice(&comp_size.to_le_bytes());
        work.write(&d, "z.zip", &v);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(
            &lines,
            "UNKNOWN z.zip:a.txt: cannot read this zip member: Overlapped entries: 'a.txt' (possible zip bomb)"
        ));
    }

    #[test]
    fn zip_short_content_matching_crc_is_a_hit() {
        let work = Work::new();
        let d = work.pkg("zipsize");
        let elf = elf_with_text(b"hello");
        let data = elf[..100].to_vec();
        let mut v = zip_bytes(&[("a.o", &data)]);
        let cd = cd_at(&v);
        // the directory claims 1000 bytes; the CRC is of the 100 there are
        v[cd + 24..cd + 28].copy_from_slice(&1000u32.to_le_bytes());
        work.write(&d, "z.zip", &v);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT z.zip:a.o: ELF"));
    }

    #[test]
    fn zip64_sentinel_without_locator_reads() {
        let work = Work::new();
        let d = work.pkg("zip64sent");
        let mut v = zip_bytes(&[("a.exe", &pe(3, false))]);
        let eocd = v.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
        v[eocd + 10..eocd + 12].copy_from_slice(&0xFFFFu16.to_le_bytes());
        work.write(&d, "z.zip", &v);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT z.zip:a.exe: PE"));
    }

    #[test]
    fn zip64_multidisk_is_unknown() {
        let work = Work::new();
        let d = work.pkg("zip64disk");
        work.write(&d, "z.zip", &zip64_bytes(&[("a.exe", &pe(3, false))], 1));
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(
            &lines,
            "UNKNOWN z.zip: cannot read the zip archive: zipfiles that span multiple disks are not supported"
        ));
        let d = work.pkg("zip64ok");
        work.write(&d, "z.zip", &zip64_bytes(&[("a.exe", &pe(3, false))], 0));
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT z.zip:a.exe: PE"));
    }

    #[test]
    fn wasm_overshoot_name_is_a_hit() {
        // an import section whose module-name length runs past
        // the section: no panic, the file is a wasm hit
        let mut v = b"\0asm\x01\0\0\0".to_vec();
        v.extend_from_slice(&[2, 5, 1, 0xC8, 0x01, b'e', b'n']);
        let scan = scan_bytes("x.wasm", &v, &ExternalTools::none());
        assert_eq!(scan.hits.len(), 1);
        assert_eq!(scan.hits[0].kind, "wasm");
        assert!(scan.unknown.is_empty());
    }

    #[test]
    fn gzip_fextra_fname_is_unknown() {
        // FEXTRA with a huge length, then FNAME: no panic, the
        // member is unread
        let mut v = vec![0x1f, 0x8b, 8, 0x0c, 0, 0, 0, 0, 0, 0xff];
        v.extend_from_slice(&0xFFFFu16.to_le_bytes());
        v.extend_from_slice(&[0; 6]);
        assert_eq!(v.len(), 18);
        let scan = scan_bytes("x.gz", &v, &ExternalTools::none());
        assert!(scan.hits.is_empty());
        assert_eq!(scan.unknown.len(), 1);
    }

    #[test]
    fn nonutf8_spec_keeps_its_exceptions() {
        let work = Work::new();
        let d = work.pkg("nonutf8");
        work.write(&d, "esbuild", &elf_with_text(b"hello"));
        // a Latin-1 byte in a comment line, then a valid exception
        let mut spec = b"Name: p\n# \xe9\n".to_vec();
        spec.extend_from_slice(b"# Source-Binary-Exception: esbuild -- bootstrap: the go compiler is written in go and needs a previous go build to compile itself\n");
        fs::write(d.join("p.spec"), spec).unwrap();
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Ok);
        assert!(has(&lines, "EXCEPTION esbuild (bootstrap:"));
    }

    #[test]
    fn cpio_kinds_told_apart() {
        let work = Work::new();
        let d = work.pkg("cpio");
        work.write(
            &d,
            "p.obscpio",
            &cpio_bytes(&[
                ("p/x.wasm", &wasm_obj()),
                ("p/A.class", &java_class()),
                ("p/fat", &fat(&[macho(), macho()])),
                ("p/a.txt", b"text"),
            ]),
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT p.obscpio:p/x.wasm: wasm"));
        assert!(has(&lines, "HIT p.obscpio:p/A.class: Java class"));
        assert!(has(&lines, "HIT p.obscpio:p/fat: Mach-O"));
        assert!(!has(&lines, "a.txt"));
    }

    #[test]
    fn coff_objects_and_near_misses() {
        let work = Work::new();
        let d = work.pkg("coff");
        let mut notes = vec![b'd', 0x86];
        for _ in 0..4 {
            notes
                .extend_from_slice(b"plain text that happens to start like an x86-64 COFF header ");
        }
        work.write(
            &d,
            "vendor.tar.gz",
            &tar_gz(&[
                (
                    "./pregenerated/x86_64-mont-nasm.o",
                    &coff(0x8664, &[b".text", b".data", b".debug$S"], 0),
                ),
                ("./pregenerated/big.obj", &bigobj()),
                ("./pregenerated/opt.o", &coff(0x8664, &[b".text"], 0xF0)),
                (
                    "./pregenerated/garbage.o",
                    &coff(0x8664, &[b"\x01\x02xyz"], 0),
                ),
                ("./notes.txt", &notes),
            ]),
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(
            &lines,
            "HIT vendor.tar.gz:./pregenerated/x86_64-mont-nasm.o: COFF object"
        ));
        assert!(has(
            &lines,
            "HIT vendor.tar.gz:./pregenerated/big.obj: COFF object"
        ));
        assert!(!has(&lines, "opt.o"));
        assert!(!has(&lines, "garbage.o"));
        assert!(!has(&lines, "notes.txt"));
    }

    fn vendor_tarball() -> Vec<u8> {
        let npm = tar_gz(&[
            ("package/addon.node", &elf_loose()),
            ("package/package.json", b"{}"),
        ]);
        tar_gz(&[("./bin/go", &elf_loose()), ("./pkg.tgz", &npm)])
    }

    #[test]
    fn exception_covers_its_glob_only() {
        let work = Work::new();
        let d = work.pkg("except");
        work.write(&d, "vendor.tar.gz", &vendor_tarball());
        work.except(
            &d,
            &format!("# Source-Binary-Exception: vendor.tar.gz:./bin/* -- bootstrap: {BOOT}"),
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(
            &lines,
            &format!("EXCEPTION vendor.tar.gz:./bin/* (bootstrap: {BOOT}): 1 hit(s)")
        ));
        assert!(has(
            &lines,
            "HIT vendor.tar.gz:./pkg.tgz!package/addon.node"
        ));
        assert!(!has(&lines, "HIT vendor.tar.gz:./bin/go"));
        assert!(has(
            &lines,
            "FIX: a binary the package ships, embeds, loads or links is never an exception: build it from source or unbundle it"
        ));
        work.except(
            &d,
            "# Source-Binary-Exception: vendor.tar.gz:./pkg.tgz!* -- firmware: a blob no source exists for",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Ok);
        assert!(has(
            &lines,
            &format!("OK: no prebuilt binaries in the sources outside the 2 excepted (bootstrap: vendor.tar.gz:./bin/*: {BOOT})")
        ));
        work.except(&d, "# Source-Binary-Exception: ./bin/* because I said so");
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "MALFORMED p.spec:4:"));
    }

    #[test]
    fn test_data_must_name_a_test_directory() {
        let work = Work::new();
        let d = work.pkg("testdata");
        // the skill fixture: the ar magic plus a name, no members
        let lib_ar = b"!<arch>\nlibwinapi.a".to_vec();
        work.write(
            &d,
            "vendor.tar.gz",
            &tar_gz(&[
                ("./tests/data/sample.so", &elf_loose()),
                ("./lib/libwinapi_x.a", &lib_ar),
            ]),
        );
        work.except(
            &d,
            "# Source-Binary-Exception: vendor.tar.gz:./lib/* -- test-data: import libs linked only on windows",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(
            &lines,
            "test-data names a test fixture, and vendor.tar.gz:./lib/* is not inside a test directory"
        ));
        work.except(
            &d,
            "# Source-Binary-Exception: latest.tar.gz:latest/* -- test-data: not a test dir",
        );
        let (_, lines) = check(&d, None, &ExternalTools::none(), false);
        assert!(has(
            &lines,
            "latest.tar.gz:latest/* is not inside a test directory"
        ));
        let d = work.pkg("testdata-ok");
        work.write(
            &d,
            "vendor.tar.gz",
            &tar_gz(&[
                ("./tests/data/sample.so", &elf_loose()),
                ("./lib/libwinapi_x.a", &lib_ar),
            ]),
        );
        work.except(
            &d,
            "# Source-Binary-Exception: vendor.tar.gz:./tests/* -- test-data: an ELF parser sample",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(
            &lines,
            "EXCEPTION vendor.tar.gz:./tests/* (test-data: an ELF parser sample): 1 hit(s)"
        ));
        assert!(has(
            &lines,
            "HIT vendor.tar.gz:./lib/libwinapi_x.a: ar archive"
        ));
    }

    #[test]
    fn test_data_autotest_and_autotests() {
        let work = Work::new();
        let d = work.pkg("autotest");
        let mut seven = b"7z\xbc\xaf\x27\x1c".to_vec();
        seven.extend_from_slice(b"rest");
        work.write(
            &d,
            "zpaqfranz-65.17.tar.gz",
            &tar_gz(&[("./zpaqfranz-65.17/AUTOTEST/sha256.7z", &seven)]),
        );
        work.except(
            &d,
            "# Source-Binary-Exception: zpaqfranz-65.17.tar.gz:*/AUTOTEST/* -- test-data: archives the autotest command reads",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Ok);
        assert!(has(
            &lines,
            "EXCEPTION zpaqfranz-65.17.tar.gz:*/AUTOTEST/* (test-data"
        ));
        let d = work.pkg("autotests");
        work.write(
            &d,
            "kio-6.0.tar.gz",
            &tar_gz(&[("./kio-6.0/autotests/data/elf-sample", &elf_loose())]),
        );
        work.except(
            &d,
            "# Source-Binary-Exception: kio-6.0.tar.gz:*/autotests/data/* -- test-data: an ELF the mimetype tests read",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Ok);
        assert!(has(
            &lines,
            "EXCEPTION kio-6.0.tar.gz:*/autotests/data/* (test-data"
        ));
    }

    #[test]
    fn bootstrap_short_why_is_malformed() {
        let work = Work::new();
        let d = work.pkg("shortboot");
        work.write(&d, "vendor.tar.gz", &vendor_tarball());
        work.except(
            &d,
            "# Source-Binary-Exception: vendor.tar.gz:./bin/* -- bootstrap: upstream-built helper embedded by the build",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "a bootstrap needs a why of 8+ words"));
    }

    fn boot_pkg(work: &Work, tag: &str, why: &str) -> PathBuf {
        let d = work.pkg(tag);
        work.write(&d, "vendor.tar.gz", &tar_gz(&[("./bin/go", &elf_loose())]));
        work.except(
            &d,
            &format!("# Source-Binary-Exception: vendor.tar.gz:./bin/* -- bootstrap: {why}"),
        );
        d
    }

    #[test]
    fn bootstrap_denials_are_refused() {
        let work = Work::new();
        const UNUSED: &str = "a file the build does not use is removed from the sources";
        for (tag, why) in [
            (
                "ringrtc",
                "upstream Android gradle bootstrap fetching their pinned gradle for mobile builds; this Linux build never invokes it and ships no part of it",
            ),
            (
                "opencode",
                "runtime grammar asset the highlighter loads, embedded at build time, never executed at build time",
            ),
            (
                "unused",
                "a prebuilt go toolchain for the windows cross build, unused on Linux",
            ),
            (
                "doesnt",
                "the upstream build script fetches it for macOS, and the Linux build does not need it",
            ),
        ] {
            let d = boot_pkg(&work, &format!("boot-{tag}"), why);
            let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
            assert_eq!(outcome.verdict, Verdict::Red, "{tag}");
            assert!(has(&lines, UNUSED), "{tag}: {lines}");
        }
        // saying it never runs once installed is fine
        let d = boot_pkg(
            &work,
            "boot-runtime",
            "the go compiler is written in go and needs a previous go build to compile itself; not needed at run time and never shipped",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Ok);
        assert!(has(&lines, "EXCEPTION vendor.tar.gz:./bin/* (bootstrap:"));
    }

    #[test]
    fn bootstrap_real_whys_are_accepted() {
        let work = Work::new();
        for (i, why) in [
            "the go 1.23 compiler is written in go and Factory's go 1.22 does not run the new bootstrap code path",
            "ghc is written in haskell; the packaged ghc can not be used because it is two major versions behind",
            "the stage0 rustc builds stage1 of the compiler from source and is not needed afterwards",
            "the bootstrap jdk compiles the new jdk, which needs a previous build of itself, and is never used outside the build",
            "the bootstrap sbcl compiles sbcl itself since lisp needs a lisp to build; nothing loads it at run time",
            "the seed swift toolchain compiles swift itself, since swift needs swift, and is not used by anything the RPM installs",
            "ghc compiles itself, and the build cannot use Factory's ghc 9.4, which is two versions behind",
        ]
        .iter()
        .enumerate()
        {
            let d = boot_pkg(&work, &format!("boot-real-{i}"), why);
            let (outcome, _) = check(&d, None, &ExternalTools::none(), false);
            assert_eq!(outcome.verdict, Verdict::Ok, "{why}");
        }
    }

    #[test]
    fn bootstrap_denial_whys_are_refused() {
        let work = Work::new();
        const UNUSED: &str = "a file the build does not use is removed from the sources";
        for (i, why) in [
            "upstream's gradle wrapper for Android; this Linux build never actually invokes it",
            "upstream's gradle wrapper for Android releases; the openSUSE build has no use for it",
            "upstream's Android gradle wrapper, which is not required by this Linux build at all",
            "upstream's Android gradle wrapper; the Linux build does not depend on it in any way",
            "upstream's Android gradle wrapper, never being invoked by the build on Linux",
            "upstream's Android gradle wrapper; only the Android build invokes it, not this one",
            "upstream's gradle wrapper for Android releases; Linux builds never invoke it",
            "upstream's gradle wrapper for Android releases; only Android builds invoke it",
            "upstream's Android gradle wrapper; the openSUSE Linux x86_64 build never invokes it",
            "upstream's Android gradle wrapper for Android releases; it is not invoked when building for Linux",
        ]
        .iter()
        .enumerate()
        {
            let d = boot_pkg(&work, &format!("boot-denial-{i}"), why);
            let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
            assert_eq!(outcome.verdict, Verdict::Red, "{why}");
            assert!(has(&lines, UNUSED), "{why}: {lines}");
        }
    }

    /// (name, bytes) fixtures, named for the tarball member.
    type NamedBytes = Vec<(String, Vec<u8>)>;

    /// The skill suite's other-platform fixtures: (name, bytes)
    /// that hold, and (name, bytes) that do not.
    fn other_platform_fixtures() -> (NamedBytes, NamedBytes) {
        let zipped = |data: &[u8]| zip_bytes(&[("lib/libx.so", data)]);
        let memory = b"\x02\x18\x01\x03env\x0f__linear_memory\x02\x00\x00";
        let mut wasm_obj = b"\0asm\x01\0\0\0".to_vec();
        wasm_obj.extend_from_slice(memory);
        wasm_obj.extend_from_slice(b"\0\x09\x07linking\x02");
        let linux = {
            let mut v = elf(62, 0, 3, false);
            v.extend_from_slice(&[0; 4096]);
            v
        };
        let ok = vec![
            (
                "x86_64-mont-nasm.obj".to_string(),
                coff(0x8664, &[b".text", b".data", b".debug$S"], 0),
            ),
            (
                "windows.0.52.0.lib".to_string(),
                ar(
                    &[
                        ("/", &[0; 8]),
                        ("/", &[0; 8]),
                        ("//", b"x\0"),
                        (
                            "KERNEL32.dll/",
                            &coff(0x8664, &[b".text", b".data", b".debug$S"], 0),
                        ),
                        ("KERNEL32.dll/", &short_import()),
                    ],
                    false,
                ),
            ),
            (
                "libwindows.0.52.0.a".to_string(),
                ar(
                    &[
                        ("/", &[0; 8]),
                        ("dmmjs00001.o/", &coff(0xAA64, &[b".text"], 0)),
                    ],
                    false,
                ),
            ),
            ("wasm32.o".to_string(), wasm_obj),
            ("libfoo.dylib".to_string(), macho()),
            (
                "libfoo-macos.a".to_string(),
                ar(&[("__.SYMDEF SORTED", &[0; 8]), ("foo.o", &macho())], true),
            ),
            ("tool.exe".to_string(), pe(3, false)),
            ("sparc.o".to_string(), elf(43, 0, 1, true)),
            ("fat.dylib".to_string(), fat(&[macho(), macho()])),
        ];
        let mut truncated_wasm = b"\0asm\x01\0\0\0".to_vec();
        truncated_wasm.extend_from_slice(memory);
        truncated_wasm.extend_from_slice(b"\0\x20\x07linking\x02");
        let mut garbled_wasm = b"\0asm\x01\0\0\0".to_vec();
        garbled_wasm.extend_from_slice(memory);
        garbled_wasm.extend_from_slice(b"\x7f\x02\0\0\0\x09\x07linking\x02");
        let mut linking_module = b"\0asm\x01\0\0\0".to_vec();
        linking_module.extend_from_slice(b"\x01\x05\x01\x60\x00\x01\x7f\x03\x02\x01\x00");
        linking_module.extend_from_slice(
            b"\x07\x07\x01\x03run\x00\x00\x0a\x06\x01\x04\x00\x41\x2a\x0b\x00\x09\x07linking\x02",
        );
        let z = zipped(&linux);
        let mut zip_in_section = {
            let mut v = Vec::new();
            v.extend_from_slice(&0x8664u16.to_le_bytes());
            v.extend_from_slice(&1u16.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v
        };
        {
            let mut sec = b".rdata\0\0".to_vec();
            sec.extend_from_slice(&0u32.to_le_bytes());
            sec.extend_from_slice(&0u32.to_le_bytes());
            sec.extend_from_slice(&(z.len() as u32).to_le_bytes());
            sec.extend_from_slice(&60u32.to_le_bytes());
            sec.extend_from_slice(&0u32.to_le_bytes());
            sec.extend_from_slice(&0u32.to_le_bytes());
            sec.extend_from_slice(&0u16.to_le_bytes());
            sec.extend_from_slice(&0u16.to_le_bytes());
            sec.extend_from_slice(&0x40000040u32.to_le_bytes());
            zip_in_section.extend_from_slice(&sec);
            zip_in_section.extend_from_slice(&z);
        }
        let huge_name = {
            let mut v = b"!<arch>\n".to_vec();
            v.extend_from_slice(
                format!(
                    "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    "#1/9999999999999", "0", "0", "0", "644", "9999999999"
                )
                .as_bytes(),
            );
            v.extend_from_slice(&[b'x'; 100]);
            v
        };
        let no = vec![
            ("x86_64.o".to_string(), elf(62, 0, 1, false)),
            ("aarch64.so".to_string(), elf(183, 0, 3, false)),
            (
                "linux.a".to_string(),
                ar(
                    &[
                        ("/", &[0; 8]),
                        ("a.o/", &coff(0x8664, &[b".text"], 0)),
                        ("b.o/", &elf(62, 0, 1, false)),
                    ],
                    false,
                ),
            ),
            ("BOOTX64.EFI".to_string(), pe(10, false)),
            ("managed.dll".to_string(), pe(3, true)),
            ("module.wasm".to_string(), wasm_module()),
            ("truncated.wasm".to_string(), truncated_wasm),
            ("garbled.wasm".to_string(), garbled_wasm),
            ("linking-module.wasm".to_string(), linking_module),
            ("freebsd.so".to_string(), elf(62, 9, 3, false)),
            (
                "symdef.a".to_string(),
                ar(
                    &[
                        ("/", &[0; 8]),
                        ("a.obj/", &coff(0x8664, &[b".text"], 0)),
                        ("__.SYMDEF", &linux),
                    ],
                    false,
                ),
            ),
            (
                "names.a".to_string(),
                ar(
                    &[
                        ("/", &[0; 8]),
                        ("//", &linux),
                        ("a.obj/", &coff(0x8664, &[b".text"], 0)),
                    ],
                    false,
                ),
            ),
            ("huge-name.a".to_string(), huge_name),
            (
                "fat-linux.dylib".to_string(),
                fat(std::slice::from_ref(&linux)),
            ),
            ("zip.dylib".to_string(), {
                let mut v = macho();
                v.extend_from_slice(&z);
                v
            }),
            ("sfx.exe".to_string(), {
                let mut v = pe(3, false);
                v.extend_from_slice(&z);
                v
            }),
            ("zip.obj".to_string(), {
                let mut v = coff(0x8664, &[b".text", b".data", b".debug$S"], 0);
                v.extend_from_slice(&z);
                v
            }),
            ("elf-appended.obj".to_string(), {
                let mut v = coff(0x8664, &[b".text", b".data", b".debug$S"], 0);
                v.extend_from_slice(&linux);
                v
            }),
            ("zip-in-section.obj".to_string(), zip_in_section),
        ];
        (ok, no)
    }

    const OPW: &str = "Windows, macOS, wasm and SPARC objects the Linux build never uses";

    #[test]
    fn other_platform_ok() {
        let work = Work::new();
        let (ok, _) = other_platform_fixtures();
        let names: Vec<String> = ok.iter().map(|(n, _)| format!("./ok/{n}")).collect();
        let entries: Vec<(&str, &[u8])> = names
            .iter()
            .zip(ok.iter())
            .map(|(n, (_, b))| (n.as_str(), b.as_slice()))
            .collect();
        let d = work.pkg("otherplat");
        work.write(&d, "v.tar.gz", &tar_gz(&entries));
        work.except(
            &d,
            &format!("# Source-Binary-Exception: v.tar.gz:./ok/* -- other-platform: {OPW}"),
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Ok, "{lines}");
        assert!(has(
            &lines,
            "EXCEPTION v.tar.gz:./ok/* (other-platform: Windows, macOS, wasm and SPARC objects the Linux build never uses): 9 hit(s), for Apple, SPARC, Windows, wasm"
        ));
    }

    #[test]
    fn other_platform_refused() {
        let work = Work::new();
        let (_, no) = other_platform_fixtures();
        for (name, bytes) in &no {
            let d = work.pkg(&format!("op-{name}"));
            work.write(
                &d,
                "v.tar.gz",
                &tar_gz(&[(format!("./no/{name}").as_str(), bytes.as_slice())]),
            );
            work.except(
                &d,
                "# Source-Binary-Exception: v.tar.gz:./no/* -- other-platform: Windows objects for another target",
            );
            let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
            assert_eq!(outcome.verdict, Verdict::Red, "{name}");
            assert!(
                has(
                    &lines,
                    &format!("other-platform holds only for a file whose bytes show another OS or CPU, not v.tar.gz:./no/{name}")
                ),
                "{name}: {lines}"
            );
        }
        // a wasm module is refused, pointing at unbundling or bootstrap
        let d = work.pkg("op-module-hint");
        work.write(
            &d,
            "v.tar.gz",
            &tar_gz(&[("./no/module.wasm", &wasm_module())]),
        );
        work.except(
            &d,
            "# Source-Binary-Exception: v.tar.gz:./no/* -- other-platform: Windows objects for another target",
        );
        let (_, lines) = check(&d, None, &ExternalTools::none(), false);
        assert!(has(
            &lines,
            "not v.tar.gz:./no/module.wasm (wasm): build it from source or unbundle it, or except it as bootstrap"
        ));
    }

    #[test]
    fn other_platform_why_must_name_the_platform() {
        let work = Work::new();
        let (ok, _) = other_platform_fixtures();
        for (i, why) in ["unused here", "objects nobody here uses"]
            .iter()
            .enumerate()
        {
            let d = work.pkg(&format!("op-why-{i}"));
            let names: Vec<String> = ok.iter().map(|(n, _)| format!("./ok/{n}")).collect();
            let entries: Vec<(&str, &[u8])> = names
                .iter()
                .zip(ok.iter())
                .map(|(n, (_, b))| (n.as_str(), b.as_slice()))
                .collect();
            work.write(&d, "v.tar.gz", &tar_gz(&entries));
            work.except(
                &d,
                &format!("# Source-Binary-Exception: v.tar.gz:./ok/* -- other-platform: {why}"),
            );
            let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
            assert_eq!(outcome.verdict, Verdict::Red, "{why}");
            assert!(has(
                &lines,
                "other-platform needs a why of 3+ words naming the platform"
            ));
        }
    }

    #[test]
    fn other_platform_unreadable_is_refused() {
        let work = Work::new();
        let d = work.pkg("op-7z");
        let mut seven = b"7z\xbc\xaf\x27\x1c".to_vec();
        seven.extend_from_slice(b"rest");
        work.write(&d, "v.tar.gz", &tar_gz(&[("./w/sdk.7z", &seven)]));
        work.except(
            &d,
            "# Source-Binary-Exception: v.tar.gz:./w/* -- other-platform: a Windows SDK archive",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "not v.tar.gz:./w/sdk.7z (not readable)"));
    }

    #[test]
    fn other_platform_then_test_data() {
        let work = Work::new();
        let d = work.pkg("op-order");
        work.write(
            &d,
            "v.tar.gz",
            &tar_gz(&[("./w/tests/fixture.o", &elf(62, 0, 1, false))]),
        );
        work.except(
            &d,
            "# Source-Binary-Exception: v.tar.gz:./w/* -- other-platform: the Windows SDK files",
        );
        work.except(
            &d,
            "# Source-Binary-Exception: v.tar.gz:./w/tests/* -- test-data: a fixture the tests only read",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Ok, "{lines}");
        assert!(has(
            &lines,
            "EXCEPTION v.tar.gz:./w/tests/* (test-data: a fixture the tests only read): 1 hit(s)"
        ));
        assert!(has(
            &lines,
            "note: exception v.tar.gz:./w/* holds for none it matches; other lines cover them"
        ));
    }

    const ANDROID: &str =
        "v.tar.gz:./w/* -- other-platform: the Android bindings, which this build never enters";

    fn java_pkg(work: &Work, tag: &str, member: &str, bytes: &[u8], line: &str) -> PathBuf {
        let d = work.pkg(tag);
        work.write(
            &d,
            "v.tar.gz",
            &tar_gz(&[(format!("./w/{member}").as_str(), bytes)]),
        );
        work.except(&d, &format!("# Source-Binary-Exception: {line}"));
        d
    }

    #[test]
    fn java_by_path() {
        let work = Work::new();
        let d = java_pkg(
            &work,
            "jv-android",
            "android/lib/A.class",
            &java_class(),
            ANDROID,
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Ok, "{lines}");
        assert!(has(
            &lines,
            "EXCEPTION v.tar.gz:./w/* (other-platform: the Android bindings, which this build never enters): 1 hit(s), for Android (by path)"
        ));
        let d = java_pkg(&work, "jv-outside", "java/A.class", &java_class(), ANDROID);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(
            &lines,
            "other-platform holds only for a file whose bytes show another OS or CPU, not v.tar.gz:./w/java/A.class (Java class)"
        ));
        assert!(has(
            &lines,
            "Java or Dalvik bytecode holds by path: in a Gradle wrapper, or under a directory named for the platform the why names"
        ));
        let d = java_pkg(&work, "jv-ios", "ios/A.class", &java_class(), ANDROID);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "not v.tar.gz:./w/ios/A.class (Java class)"));
        let d = work.pkg("jv-gradle-wrapper");
        work.write(
            &d,
            "v.tar.gz",
            &tar_gz(&[(
                "./w/kn/gradle/wrapper/gradle-wrapper.jar",
                &zip_bytes(&[("org/gradle/wrapper/GradleWrapperMain.class", &java_class())]),
            )]),
        );
        work.except(
            &d,
            "# Source-Binary-Exception: v.tar.gz:./w/*/gradle/wrapper/gradle-wrapper.jar!* -- other-platform: the Gradle wrapper of the Android bindings",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Ok, "{lines}");
        assert!(has(&lines, "1 hit(s), for a Gradle wrapper (by path)"));
        let d = work.pkg("jv-not-the-wrapper");
        work.write(
            &d,
            "v.tar.gz",
            &tar_gz(&[(
                "./w/lib/gradle/wrapper/tool.jar",
                &zip_bytes(&[("org/gradle/wrapper/GradleWrapperMain.class", &java_class())]),
            )]),
        );
        work.except(
            &d,
            "# Source-Binary-Exception: v.tar.gz:./w/* -- other-platform: the Gradle wrapper of the Android bindings",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(
            &lines,
            "not v.tar.gz:./w/lib/gradle/wrapper/tool.jar!org/gradle/wrapper/GradleWrapperMain.class (Java class)"
        ));
    }

    #[test]
    fn java_dotdot_voids_the_path() {
        let work = Work::new();
        let d = work.pkg("jv-dotdot");
        work.write(
            &d,
            "v.tar.gz",
            &tar_gz(&[
                ("./w/android/../java/A.class", &java_class()),
                (
                    "./w/gradle/wrapper/../../x/gradle/wrapper/gradle-wrapper.jar",
                    &zip_bytes(&[("org/gradle/wrapper/GradleWrapperMain.class", &java_class())]),
                ),
            ]),
        );
        work.except(
            &d,
            "# Source-Binary-Exception: v.tar.gz:./w/* -- other-platform: the Gradle wrapper of the Android bindings",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(
            &lines,
            "not v.tar.gz:./w/android/../java/A.class (Java class) and 1 more"
        ));
    }

    #[test]
    fn dex_loose_and_in_archives() {
        let work = Work::new();
        let d = work.pkg("dex");
        work.write(&d, "classes.dex", &dex());
        work.write(&d, "notes.txt", b"dex\nabc\0 notes\n");
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT classes.dex: Dalvik dex"));
        assert!(!has(&lines, "notes.txt"));
        let d = work.pkg("dex-zip");
        work.write(&d, "app.apk", &zip_bytes(&[("classes.dex", &dex())]));
        work.write(&d, "lib.aar", &zip_bytes(&[("classes.dex", &dex())]));
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT app.apk:classes.dex: Dalvik dex"));
        assert!(has(&lines, "HIT lib.aar:classes.dex: Dalvik dex"));
        let d = java_pkg(
            &work,
            "jv-dex-android",
            "android/lib/classes.dex",
            &dex(),
            ANDROID,
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Ok, "{lines}");
        assert!(has(
            &lines,
            "EXCEPTION v.tar.gz:./w/* (other-platform: the Android bindings, which this build never enters): 1 hit(s), for Android (by path)"
        ));
        let d = java_pkg(&work, "jv-dex-outside", "java/classes.dex", &dex(), ANDROID);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(
            &lines,
            "other-platform holds only for a file whose bytes show another OS or CPU, not v.tar.gz:./w/java/classes.dex (Dalvik dex)"
        ));
        assert!(has(&lines, "Java or Dalvik bytecode holds by path"));
        let d = java_pkg(
            &work,
            "jv-linux-elf",
            "android/jni/libx.so",
            &elf(183, 0, 3, false),
            ANDROID,
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "not v.tar.gz:./w/android/jni/libx.so (ELF)"));
    }

    #[test]
    fn unknowns_are_never_clean() {
        let work = Work::new();
        let d = work.pkg("unknown");
        let mut seven = b"7z\xbc\xaf\x27\x1c".to_vec();
        seven.extend_from_slice(b"rest");
        work.write(&d, "legacy.7z", &seven);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(&lines, "UNKNOWN legacy.7z: a 7z archive"));
        work.write(
            &d,
            "big.tar.zst",
            b"version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 1\n",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(&lines, "UNKNOWN big.tar.zst: a git-lfs pointer"));
        fs::remove_file(d.join("big.tar.zst")).unwrap();
        fs::remove_file(d.join("legacy.7z")).unwrap();
        work.write(&d, "t.tar.gz", &tar_gz(&[("./tests/legacy.7z", &seven)]));
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(
            &lines,
            "UNKNOWN t.tar.gz:./tests/legacy.7z: a 7z archive"
        ));
        work.except(
            &d,
            "# Source-Binary-Exception: t.tar.gz:./tests/* -- test-data: an extractor test archive",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Ok, "{lines}");
        assert!(has(&lines, "EXCEPTION t.tar.gz:./tests/*"));
        let d = work.pkg("truncated");
        let full = vendor_tarball();
        work.write(&d, "cut.tar.gz", &full[..40]);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(&lines, "UNKNOWN cut.tar.gz"));
    }

    #[test]
    fn not_a_directory() {
        let work = Work::new();
        let err = check_directory(
            &work.root.join("nonexistent"),
            None,
            &ExternalTools::none(),
            false,
        )
        .unwrap_err();
        assert!(err.contains("is not a directory"));
    }

    /// An rpms directory holding one fake RPM whose payload the
    /// fake rpm2cpio reads from `cpio`.
    fn rpms_with(work: &Work, name: &str, cpio: &[u8]) -> (PathBuf, ExternalTools) {
        let rpms = work.root.join(name);
        fs::create_dir_all(&rpms).unwrap();
        fs::write(rpms.join("s-1-0.noarch.rpm"), b"a fake rpm").unwrap();
        (rpms, fake_rpm2cpio(work, cpio))
    }

    fn shipped_pkg(work: &Work, tag: &str) -> PathBuf {
        let d = work.pkg(tag);
        work.write(
            &d,
            "vendor.tar.gz",
            &tar_gz(&[("./bin/go", &elf_loose()), ("./bin/helper", &elf_helper())]),
        );
        work.except(
            &d,
            &format!("# Source-Binary-Exception: vendor.tar.gz:./* -- bootstrap: {BOOT}"),
        );
        d
    }

    #[test]
    fn shipped_sha_and_embed() {
        let work = Work::new();
        let d = shipped_pkg(&work, "ship");
        let mut app = pseudo_random(31, 5000);
        app.extend_from_slice(&elf_helper());
        app.extend_from_slice(&pseudo_random(32, 3000));
        let (rpms, tools) = rpms_with(
            &work,
            "rpms",
            &cpio_bytes(&[("./usr/bin/go", &elf_loose()), ("./usr/bin/app", &app)]),
        );
        let (outcome, lines) = check(&d, Some(&rpms), &tools, false);
        assert_eq!(outcome.verdict, Verdict::Red, "{lines}");
        assert!(has(
            &lines,
            "SHIPPED s-1-0.noarch.rpm:./usr/bin/go is the prebuilt vendor.tar.gz:./bin/go"
        ));
        assert!(has(
            &lines,
            "SHIPPED s-1-0.noarch.rpm:./usr/bin/app embeds the prebuilt vendor.tar.gz:./bin/helper"
        ));
    }

    #[test]
    fn shipped_subdir_and_firmware() {
        let work = Work::new();
        let d = shipped_pkg(&work, "ship-subdir");
        let sub = work.root.join("rpms-sub");
        fs::create_dir_all(sub.join("noarch")).unwrap();
        fs::write(sub.join("noarch").join("s-1-0.noarch.rpm"), b"a fake rpm").unwrap();
        let tools = fake_rpm2cpio(&work, &cpio_bytes(&[("./usr/bin/go", &elf_loose())]));
        let (outcome, lines) = check(&d, Some(&sub), &tools, false);
        assert_eq!(outcome.verdict, Verdict::Red, "{lines}");
        assert!(has(
            &lines,
            "SHIPPED noarch/s-1-0.noarch.rpm:./usr/bin/go is the prebuilt vendor.tar.gz:./bin/go"
        ));
        // firmware alone may ship
        let spec = d.join("p.spec");
        let content = fs::read_to_string(&spec).unwrap();
        let content = content.replace("-- bootstrap:", "-- firmware:");
        fs::write(spec, content).unwrap();
        let (outcome, lines) = check(&d, Some(&sub), &tools, false);
        assert_eq!(outcome.verdict, Verdict::Ok, "{lines}");
        assert!(has(&lines, "read for shipped ones"));
    }

    /// The fingerprint test's shared bytes: a symbol table and a
    /// code member, and the archive holding them.
    fn fp_fixture() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let symtab = pseudo_random(11, 8192);
        let member = pseudo_random(12, 6144);
        let lib = ar(&[("/", &symtab), ("x.o/", &member)], false);
        (symtab, member, lib)
    }

    #[test]
    fn shipped_padding_and_shared_symtab_are_no_embed() {
        let work = Work::new();
        let (symtab, _, lib) = fp_fixture();
        let mut padded = b"\x7fELF\x02\x01\x01\x00".to_vec();
        padded.extend_from_slice(&[0; 12288]);
        padded.extend_from_slice(&pseudo_random(13, 6144));
        let d = work.pkg("fp");
        work.write(
            &d,
            "fp.tar.gz",
            &tar_gz(&[("./tests/padded.so", &padded), ("./lib/libx.a", &lib)]),
        );
        work.except(
            &d,
            &format!("# Source-Binary-Exception: fp.tar.gz:./* -- bootstrap: {BOOT}"),
        );
        let mut zeros = b"other".to_vec();
        zeros.extend_from_slice(&[0; 16384]);
        zeros.extend_from_slice(&pseudo_random(14, 4096));
        let mut symtab_file = pseudo_random(15, 3000);
        symtab_file.extend_from_slice(&symtab);
        symtab_file.extend_from_slice(&pseudo_random(16, 3000));
        let (rpms, tools) = rpms_with(
            &work,
            "rpms-fp",
            &cpio_bytes(&[
                ("./usr/share/f/zeros", &zeros),
                ("./usr/share/f/symtab", &symtab_file),
            ]),
        );
        let (outcome, lines) = check(&d, Some(&rpms), &tools, false);
        assert_eq!(outcome.verdict, Verdict::Ok, "{lines}");
        assert!(has(&lines, "read for shipped ones"));
        assert!(!has(&lines, "SHIPPED"));
    }

    #[test]
    fn embeds_archive_code_is_for_the_review() {
        let work = Work::new();
        let (_, member, lib) = fp_fixture();
        let d = work.pkg("fp-emb");
        work.write(&d, "fp.tar.gz", &tar_gz(&[("./lib/libx.a", &lib)]));
        work.except(
            &d,
            &format!("# Source-Binary-Exception: fp.tar.gz:./* -- bootstrap: {BOOT}"),
        );
        let mut linked = pseudo_random(17, 2000);
        linked.extend_from_slice(&member);
        linked.extend_from_slice(&pseudo_random(18, 2000));
        let (rpms, tools) = rpms_with(
            &work,
            "rpms-emb",
            &cpio_bytes(&[("./usr/lib/f/lib", &linked)]),
        );
        let (outcome, lines) = check(&d, Some(&rpms), &tools, false);
        assert_eq!(outcome.verdict, Verdict::Ok, "{lines}");
        assert!(has(
            &lines,
            "EMBEDS? s-1-0.noarch.rpm:./usr/lib/f/lib shares code with the prebuilt fp.tar.gz:./lib/libx.a"
        ));
        assert!(!has(&lines, "SHIPPED"));
        // an exact copy of the archive stays red
        let (rpms, tools) = rpms_with(
            &work,
            "rpms-copy",
            &cpio_bytes(&[("./usr/lib/f/lib", &lib)]),
        );
        let (outcome, lines) = check(&d, Some(&rpms), &tools, false);
        assert_eq!(outcome.verdict, Verdict::Red, "{lines}");
        assert!(has(
            &lines,
            "SHIPPED s-1-0.noarch.rpm:./usr/lib/f/lib is the prebuilt fp.tar.gz:./lib/libx.a"
        ));
    }

    #[test]
    fn embeds_test_data_archive_is_shipped() {
        let work = Work::new();
        let (_, member, lib) = fp_fixture();
        let d = work.pkg("tdlib");
        work.write(&d, "tdl.tar.gz", &tar_gz(&[("./tests/libx.a", &lib)]));
        work.except(
            &d,
            "# Source-Binary-Exception: tdl.tar.gz:./tests/* -- test-data: an archive the ar tests read",
        );
        let mut linked = pseudo_random(17, 2000);
        linked.extend_from_slice(&member);
        linked.extend_from_slice(&pseudo_random(18, 2000));
        let (rpms, tools) = rpms_with(
            &work,
            "rpms-td",
            &cpio_bytes(&[("./usr/lib/f/lib", &linked)]),
        );
        let (outcome, lines) = check(&d, Some(&rpms), &tools, false);
        assert_eq!(outcome.verdict, Verdict::Red, "{lines}");
        assert!(has(
            &lines,
            "SHIPPED s-1-0.noarch.rpm:./usr/lib/f/lib embeds the prebuilt tdl.tar.gz:./tests/libx.a"
        ));
    }

    #[test]
    fn other_platform_shipped_is_red() {
        let work = Work::new();
        let (ok, _) = other_platform_fixtures();
        let names: Vec<String> = ok.iter().map(|(n, _)| format!("./ok/{n}")).collect();
        let entries: Vec<(&str, &[u8])> = names
            .iter()
            .zip(ok.iter())
            .map(|(n, (_, b))| (n.as_str(), b.as_slice()))
            .collect();
        let d = work.pkg("op-ship");
        work.write(&d, "v.tar.gz", &tar_gz(&entries));
        work.except(
            &d,
            &format!("# Source-Binary-Exception: v.tar.gz:./ok/* -- other-platform: {OPW}"),
        );
        let (rpms, tools) = rpms_with(
            &work,
            "rpms-op",
            &cpio_bytes(&[("./usr/lib/f/lib", &pe(3, false))]),
        );
        let (outcome, lines) = check(&d, Some(&rpms), &tools, false);
        assert_eq!(outcome.verdict, Verdict::Red, "{lines}");
        assert!(has(
            &lines,
            "SHIPPED s-1-0.noarch.rpm:./usr/lib/f/lib is the prebuilt v.tar.gz:./ok/tool.exe"
        ));
    }

    #[test]
    fn other_platform_path_shipped_is_red() {
        let work = Work::new();
        let d = work.pkg("jv-ship");
        work.write(
            &d,
            "v.tar.gz",
            &tar_gz(&[("./w/android/lib/A.class", &java_class())]),
        );
        work.except(&d, &format!("# Source-Binary-Exception: {ANDROID}"));
        let (rpms, tools) = rpms_with(
            &work,
            "rpms-jv",
            &cpio_bytes(&[("./usr/lib/f/lib", &java_class())]),
        );
        let (outcome, lines) = check(&d, Some(&rpms), &tools, false);
        assert_eq!(outcome.verdict, Verdict::Red, "{lines}");
        assert!(has(
            &lines,
            "SHIPPED s-1-0.noarch.rpm:./usr/lib/f/lib is the prebuilt v.tar.gz:./w/android/lib/A.class"
        ));
        let d = work.pkg("dex-ship");
        work.write(
            &d,
            "v.tar.gz",
            &tar_gz(&[("./w/android/lib/classes.dex", &dex())]),
        );
        work.except(&d, &format!("# Source-Binary-Exception: {ANDROID}"));
        let (rpms, tools) = rpms_with(
            &work,
            "rpms-dex",
            &cpio_bytes(&[("./usr/lib/f/lib", &dex())]),
        );
        let (outcome, lines) = check(&d, Some(&rpms), &tools, false);
        assert_eq!(outcome.verdict, Verdict::Red, "{lines}");
        assert!(has(
            &lines,
            "SHIPPED s-1-0.noarch.rpm:./usr/lib/f/lib is the prebuilt v.tar.gz:./w/android/lib/classes.dex"
        ));
    }

    #[test]
    fn shipped_small_helper_embedded_in_a_bundle() {
        let work = Work::new();
        let helper = elf_with_text(&pseudo_random(21, 600));
        let d = work.pkg("tiny");
        work.write(&d, "tiny.tar.gz", &tar_gz(&[("./bin/pty-helper", &helper)]));
        work.except(
            &d,
            &format!("# Source-Binary-Exception: tiny.tar.gz:./* -- bootstrap: {BOOT}"),
        );
        let mut bundle = pseudo_random(22, 3000);
        bundle.extend_from_slice(&helper);
        bundle.extend_from_slice(&pseudo_random(23, 3000));
        let (rpms, tools) = rpms_with(
            &work,
            "rpms-tiny",
            &cpio_bytes(&[("./usr/lib/f/lib", &bundle)]),
        );
        let (outcome, lines) = check(&d, Some(&rpms), &tools, false);
        assert_eq!(outcome.verdict, Verdict::Red, "{lines}");
        assert!(has(
            &lines,
            "SHIPPED s-1-0.noarch.rpm:./usr/lib/f/lib embeds the prebuilt tiny.tar.gz:./bin/pty-helper"
        ));
    }

    #[test]
    fn no_rpms_and_no_rpm2cpio() {
        let work = Work::new();
        let d = shipped_pkg(&work, "norpms");
        let empty = work.root.join("norpms");
        fs::create_dir_all(&empty).unwrap();
        let tools = fake_rpm2cpio(&work, &cpio_bytes(&[]));
        let (outcome, lines) = check(&d, Some(&empty), &tools, false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(
            &lines,
            &format!("UNKNOWN {}: no binary RPM to read", empty.display())
        ));
        // no rpm2cpio at all: the RPMs cannot be read
        let rpms = work.root.join("rpms-none");
        fs::create_dir_all(&rpms).unwrap();
        fs::write(rpms.join("s-1-0.noarch.rpm"), b"a fake rpm").unwrap();
        let (outcome, lines) = check(&d, Some(&rpms), &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(
            &lines,
            &format!("UNKNOWN {}: no rpm2cpio to read the RPMs", rpms.display())
        ));
    }

    #[test]
    fn fnmatch_cases() {
        assert!(fnmatch("*.tar.gz", "vendor.tar.gz"));
        assert!(fnmatch("vendor.tar.gz:./bin/*", "vendor.tar.gz:./bin/go"));
        assert!(!fnmatch("vendor.tar.gz:./bin/*", "vendor.tar.gz:./pkg.tgz"));
        assert!(fnmatch("v.tar.gz:./w/*/gradle/wrapper/gradle-wrapper.jar!*", "v.tar.gz:./w/kn/gradle/wrapper/gradle-wrapper.jar!org/gradle/wrapper/GradleWrapperMain.class"));
        assert!(fnmatch("a[0-9].txt", "a5.txt"));
        assert!(!fnmatch("a[0-9].txt", "ax.txt"));
        assert!(fnmatch("a[!0-9].txt", "ax.txt"));
        assert!(fnmatch("a?.txt", "ab.txt"));
        assert!(fnmatch("?", "é"));
        assert!(fnmatch("a[]b].txt", "a].txt"));
        assert!(fnmatch("a[.txt", "a[.txt"));
    }

    #[test]
    fn denial_detection() {
        assert!(denial("the Linux build never invokes it").is_some());
        assert!(denial("a prebuilt go toolchain, unused on Linux").is_some());
        assert!(denial("the build does not need it").is_some());
        assert!(denial("not needed at run time and never shipped").is_none());
        assert!(denial("nothing loads it at run time").is_none());
        assert!(denial(
            "the go compiler is written in go and needs a previous go build to compile itself"
        )
        .is_none());
        // the determiner counts as the one intervening word
        assert_eq!(
            denial(
                "only the build invokes it, never the installed package, \
                 and the toolchain builds the compiler from source"
            )
            .as_deref(),
            Some("only the build invokes")
        );
        // a build word may start a hyphenated word
        assert_eq!(
            denial("the upstream tool is not used by the build-time environment at all for Linux")
                .as_deref(),
            Some("not used by the build")
        );
        // ...but not end one when the build must follow the preposition
        assert!(denial("the tool is not used by the pre-build step in any way at all").is_none());
        // a negation may start inside a hyphenated word
        assert_eq!(
            denial("the tool is well-not invoked by the build on Linux at all today").as_deref(),
            Some("not invoked by the build")
        );
        // a build word may follow an apostrophe
        assert_eq!(
            denial(
                "'build never invokes it, the toolchain builds the compiler from source \
                 and needs a previous build"
            )
            .as_deref(),
            Some("build never invokes")
        );
    }

    /// A tar header for a member of `size` bytes, with no data
    /// after it.
    fn tar_header_only(name: &str, size: usize) -> Vec<u8> {
        let mut hdr = vec![0u8; 512];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", size).as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|c| *c as u32).sum();
        hdr[148..156].copy_from_slice(format!("{:06o}\0 ", sum).as_bytes());
        hdr
    }

    /// A wasm file whose second section's size is a 10-byte
    /// LEB128 ending in `last`: 0x02 is 2**64 (too big),
    /// 0x01 is 2**63 (fits).
    fn wasm_leb10(last: u8) -> Vec<u8> {
        let mut v = b"\0asm\x01\0\0\0".to_vec();
        let custom = b"\x07linking";
        v.push(0);
        v.push(custom.len() as u8);
        v.extend_from_slice(custom);
        v.push(0x0c);
        v.extend_from_slice(&[0x80; 9]);
        v.push(last);
        let imp = b"\x01\x03env\x0f__linear_memory\x02\x00\x01";
        v.push(2);
        v.push(imp.len() as u8);
        v.extend_from_slice(imp);
        v
    }

    #[test]
    fn pax_empty_keyword_is_an_invalid_header() {
        let work = Work::new();
        let d = work.pkg("paxkw");
        let elf = elf_with_text(b"hello");
        // a framing-valid record with an empty keyword, first
        work.write(&d, "v.tar", &tar_pax(b'x', &[("", "v")], "elf.o", &elf));
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(
            &lines,
            "UNKNOWN v.tar: cannot read the tar archive: invalid header"
        ));
        // mid-archive the same record ends the archive cleanly,
        // so the member after it is never scanned
        let d = work.pkg("paxkwmid");
        let mut v = tar_bytes(&[("readme.txt", b"hello\n")]);
        v.truncate(v.len() - 1024);
        v.extend_from_slice(&tar_pax(b'x', &[("", "v")], "elf.o", &elf));
        work.write(&d, "v.tar", &v);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Ok);
        assert!(!has(&lines, "elf.o"));
    }

    #[test]
    fn zip_unicode_path_extra_is_validated() {
        let work = Work::new();
        let d = work.pkg("zip7075short");
        // a 0x7075 field with only 3 bytes of data
        let mut extra = Vec::new();
        extra.extend_from_slice(&0x7075u16.to_le_bytes());
        extra.extend_from_slice(&3u16.to_le_bytes());
        extra.extend_from_slice(&[1, 2, 3]);
        work.write(
            &d,
            "z.zip",
            &zip_cd_extra("a.o", &elf_with_text(b"hello"), &extra),
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(
            &lines,
            "UNKNOWN z.zip: cannot read the zip archive: Corrupt unicode path extra field (0x7075)"
        ));
        let d = work.pkg("zip7075utf8");
        // version 1, the CRC of the directory name, invalid UTF-8
        let mut data = Vec::new();
        data.push(1);
        data.extend_from_slice(&crc32(b"a.o").to_le_bytes());
        data.extend_from_slice(&[0xff, 0xfe]);
        let mut extra = Vec::new();
        extra.extend_from_slice(&0x7075u16.to_le_bytes());
        extra.extend_from_slice(&(data.len() as u16).to_le_bytes());
        extra.extend_from_slice(&data);
        work.write(
            &d,
            "z.zip",
            &zip_cd_extra("a.o", &elf_with_text(b"hello"), &extra),
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(has(
            &lines,
            "UNKNOWN z.zip: cannot read the zip archive: Corrupt unicode path extra field (0x7075): invalid utf-8 bytes"
        ));
        // a valid one renames the member to the Unicode name
        let d = work.pkg("zip7075ok");
        let mut data = Vec::new();
        data.push(1);
        data.extend_from_slice(&crc32(b"a.o").to_le_bytes());
        data.extend_from_slice(b"b.o");
        let mut extra = Vec::new();
        extra.extend_from_slice(&0x7075u16.to_le_bytes());
        extra.extend_from_slice(&(data.len() as u16).to_le_bytes());
        extra.extend_from_slice(&data);
        work.write(
            &d,
            "z.zip",
            &zip_cd_extra("a.o", &elf_with_text(b"hello"), &extra),
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT z.zip:b.o: ELF"));
    }

    #[test]
    fn wasm_leb128_overflow_is_not_a_platform() {
        let work = Work::new();
        // the section size is 2**64: no platform, so the
        // other-platform exception does not hold
        let d = work.pkg("wasmleb");
        work.write(&d, "x.wasm", &wasm_leb10(0x02));
        work.except(
            &d,
            "# Source-Binary-Exception: x.wasm -- other-platform: wasm objects the Linux build never uses",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT x.wasm: wasm"));
        // 2**63 fits in a u64 but still cannot fit in the file:
        // no platform either, and no panic on either path
        let d = work.pkg("wasmlebok");
        work.write(&d, "x.wasm", &wasm_leb10(0x01));
        work.except(
            &d,
            "# Source-Binary-Exception: x.wasm -- other-platform: wasm objects the Linux build never uses",
        );
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Red);
        assert!(has(&lines, "HIT x.wasm: wasm"));
    }

    #[test]
    fn tar_truncated_member_is_unread_not_a_hit() {
        let work = Work::new();
        let d = work.pkg("tartrunc");
        // the header declares 512 bytes of ELF; only 100 follow
        let elf = elf_with_text(b"hello");
        let mut data = elf[..24].to_vec();
        data.resize(100, 0);
        let mut v = tar_header_only("a.o", 512);
        v.extend_from_slice(&data);
        work.write(&d, "v.tar", &v);
        let (outcome, lines) = check(&d, None, &ExternalTools::none(), false);
        assert_eq!(outcome.verdict, Verdict::Unknown);
        assert!(!has(&lines, "HIT"));
        assert!(has(
            &lines,
            "UNKNOWN v.tar: cannot read the tar archive: unexpected end of data"
        ));
    }
}
