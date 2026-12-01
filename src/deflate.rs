//! Raw DEFLATE decoding and gzip members, pure `std`.
//!
//! geectl carries no compression crate, and the prebuilt-binary
//! scan reads gzip tarballs and deflated zip members, so the
//! decoder lives here instead: RFC 1951, stored, fixed-Huffman
//! and dynamic-Huffman blocks, plus the gzip framing (RFC 1952)
//! with CRC and length checks. `xz`, `zstd` and `bzip2` are not
//! reimplemented — the scanner shells out to the system tools
//! for those, and reports an archive unread when the tool is
//! missing. The skill's script instead falls back to its own
//! `lzma` and `bz2` modules for xz and bzip2, so on a host
//! without those tools it scans where geectl reports unread.

use std::fmt;

/// The largest decompressed output a single stream may produce:
/// a tarball that expands past this is reported unread instead
/// of growing memory without bound.
pub const DECOMPRESSED_CAP: usize = 1 << 30;

/// A DEFLATE or gzip stream that does not decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeflateError(pub String);

impl fmt::Display for DeflateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DeflateError {}

fn err(message: &str) -> DeflateError {
    DeflateError(message.to_string())
}

/// Bits, least-significant first, out of a byte slice.
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u64,
    bitcnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader {
            data,
            pos: 0,
            bitbuf: 0,
            bitcnt: 0,
        }
    }

    fn bits(&mut self, n: u32) -> Result<u32, DeflateError> {
        if n > 32 {
            return Err(err("deflate: a field wider than 32 bits"));
        }
        while self.bitcnt < n {
            let Some(&byte) = self.data.get(self.pos) else {
                return Err(err("deflate: truncated stream"));
            };
            self.pos += 1;
            self.bitbuf |= (byte as u64) << self.bitcnt;
            self.bitcnt += 8;
        }
        let value = (self.bitbuf & ((1u64 << n) - 1)) as u32;
        self.bitbuf >>= n;
        self.bitcnt -= n;
        Ok(value)
    }

    fn align_byte(&mut self) {
        let drop = self.bitcnt % 8;
        self.bitbuf >>= drop;
        self.bitcnt -= drop;
    }

    /// Bytes of the input consumed so far, after aligning to the
    /// next byte boundary: the buffered whole bytes are not yet
    /// consumed.
    fn bytes_consumed(&mut self) -> usize {
        self.align_byte();
        self.pos - (self.bitcnt / 8) as usize
    }
}

/// A canonical Huffman code: the count of codes of each length,
/// and the symbols in code order (the RFC 1951 `puff` shape).
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn from_lengths(lengths: &[u8]) -> Result<Huffman, DeflateError> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(err("deflate: a code length over 15"));
            }
            counts[len as usize] += 1;
        }
        // an over-subscribed code (more codes than the lengths
        // leave room for) is not a Huffman code at all; an
        // incomplete one is left to decode, which errors on a
        // bit pattern with no symbol — the fixed distance table
        // itself is incomplete, so completeness is not checked
        // here.
        let mut left: i32 = 1;
        for count in counts.iter().skip(1) {
            left = left * 2 - *count as i32;
            if left < 0 {
                return Err(err("deflate: an over-subscribed Huffman code"));
            }
        }
        counts[0] = 0;
        let mut offsets = [0u16; 16];
        for len in 1..16 {
            offsets[len] = offsets[len - 1] + counts[len - 1];
        }
        let mut symbols = vec![0u16; lengths.iter().filter(|&&l| l > 0).count()];
        for (symbol, &len) in lengths.iter().enumerate() {
            if len > 0 {
                symbols[offsets[len as usize] as usize] = symbol as u16;
                offsets[len as usize] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, DeflateError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=15 {
            code |= reader.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(err("deflate: a code with no symbol"))
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn fixed_literal() -> Huffman {
    let mut lengths = [0u8; 288];
    for (i, len) in lengths.iter_mut().enumerate() {
        *len = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    Huffman::from_lengths(&lengths).expect("fixed literal lengths are valid")
}

fn fixed_distance() -> Huffman {
    Huffman::from_lengths(&[5u8; 30]).expect("fixed distance lengths are valid")
}

fn dynamic_tables(reader: &mut BitReader<'_>) -> Result<(Huffman, Huffman), DeflateError> {
    let hlit = reader.bits(5)? as usize + 257;
    let hdist = reader.bits(5)? as usize + 1;
    let hclen = reader.bits(4)? as usize + 4;
    let mut cl_lengths = [0u8; 19];
    for &slot in CODE_LENGTH_ORDER.iter().take(hclen) {
        cl_lengths[slot] = reader.bits(3)? as u8;
    }
    let cl = Huffman::from_lengths(&cl_lengths)?;
    let total = hlit + hdist;
    let mut lengths = vec![0u8; total];
    let mut i = 0;
    while i < total {
        let sym = cl.decode(reader)?;
        match sym {
            0..=15 => {
                lengths[i] = sym as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err(err("deflate: a repeat with no previous length"));
                }
                let prev = lengths[i - 1];
                let repeat = 3 + reader.bits(2)? as usize;
                if i + repeat > total {
                    return Err(err("deflate: a repeat past the lengths"));
                }
                for _ in 0..repeat {
                    lengths[i] = prev;
                    i += 1;
                }
            }
            17 => {
                let repeat = 3 + reader.bits(3)? as usize;
                if i + repeat > total {
                    return Err(err("deflate: a repeat past the lengths"));
                }
                i += repeat;
            }
            18 => {
                let repeat = 11 + reader.bits(7)? as usize;
                if i + repeat > total {
                    return Err(err("deflate: a repeat past the lengths"));
                }
                i += repeat;
            }
            _ => return Err(err("deflate: a bad code-length symbol")),
        }
    }
    let literal = Huffman::from_lengths(&lengths[..hlit])?;
    let distance = Huffman::from_lengths(&lengths[hlit..])?;
    Ok((literal, distance))
}

fn inflate_block(
    reader: &mut BitReader<'_>,
    literal: &Huffman,
    distance: &Huffman,
    out: &mut Vec<u8>,
) -> Result<(), DeflateError> {
    loop {
        let sym = literal.decode(reader)?;
        match sym {
            0..=255 => {
                if out.len() >= DECOMPRESSED_CAP {
                    return Err(err("deflate: output past 1 GiB"));
                }
                out.push(sym as u8);
            }
            256 => return Ok(()),
            257..=285 => {
                let slot = (sym - 257) as usize;
                let len = LENGTH_BASE[slot] as usize + reader.bits(LENGTH_EXTRA[slot])? as usize;
                let dsym = distance.decode(reader)? as usize;
                if dsym >= 30 {
                    return Err(err("deflate: a distance symbol over 29"));
                }
                let dist = DIST_BASE[dsym] as usize + reader.bits(DIST_EXTRA[dsym])? as usize;
                if dist == 0 || dist > out.len() {
                    return Err(err("deflate: a distance past the output"));
                }
                if out.len() + len > DECOMPRESSED_CAP {
                    return Err(err("deflate: output past 1 GiB"));
                }
                let start = out.len() - dist;
                for i in 0..len {
                    let byte = out[start + i];
                    out.push(byte);
                }
            }
            _ => return Err(err("deflate: a literal symbol over 285")),
        }
    }
}

/// The raw DEFLATE stream in `data`, and the input bytes it
/// consumed: a deflated zip member is exactly its stream, while
/// a gzip member needs the count to find its trailer.
pub fn inflate(data: &[u8]) -> Result<(Vec<u8>, usize), DeflateError> {
    let mut reader = BitReader::new(data);
    let mut out = Vec::new();
    loop {
        let bfinal = reader.bits(1)?;
        let btype = reader.bits(2)?;
        match btype {
            0 => {
                reader.align_byte();
                let len = u16::from_le_bytes([
                    reader.data.get(reader.pos).copied().unwrap_or(0),
                    reader.data.get(reader.pos + 1).copied().unwrap_or(0),
                ]) as usize;
                let nlen = u16::from_le_bytes([
                    reader.data.get(reader.pos + 2).copied().unwrap_or(0),
                    reader.data.get(reader.pos + 3).copied().unwrap_or(0),
                ]) as usize;
                if len != (!nlen & 0xFFFF) {
                    return Err(err("deflate: a stored block whose LEN and NLEN disagree"));
                }
                reader.pos += 4;
                if reader.pos + len > reader.data.len() {
                    return Err(err("deflate: a stored block past the input"));
                }
                if out.len() + len > DECOMPRESSED_CAP {
                    return Err(err("deflate: output past 1 GiB"));
                }
                out.extend_from_slice(&reader.data[reader.pos..reader.pos + len]);
                reader.pos += len;
            }
            1 => {
                let literal = fixed_literal();
                let distance = fixed_distance();
                inflate_block(&mut reader, &literal, &distance, &mut out)?;
            }
            2 => {
                let (literal, distance) = dynamic_tables(&mut reader)?;
                inflate_block(&mut reader, &literal, &distance, &mut out)?;
            }
            _ => return Err(err("deflate: a reserved block type")),
        }
        if bfinal == 1 {
            break;
        }
    }
    let consumed = reader.bytes_consumed();
    Ok((out, consumed))
}

const fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                0xEDB8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = crc32_table();

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc = CRC32_TABLE[((crc ^ byte as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

/// The gzip members in `data`, concatenated: every member's
/// header, deflate stream, CRC and length are checked, and
/// trailing bytes that start no member are an error.
pub fn gunzip(data: &[u8]) -> Result<Vec<u8>, DeflateError> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < data.len() {
        if data.len() - pos < 18 {
            return Err(err("gzip: a truncated member"));
        }
        if data[pos..pos + 2] != [0x1F, 0x8B] || data[pos + 2] != 8 {
            return Err(err("gzip: a member that is not gzip"));
        }
        let flags = data[pos + 3];
        let mut at = pos + 10;
        if flags & 0x04 != 0 {
            // FEXTRA: a length and that many bytes.
            if at + 2 > data.len() {
                return Err(err("gzip: a truncated extra field"));
            }
            let xlen = u16::from_le_bytes([data[at], data[at + 1]]) as usize;
            at += 2 + xlen;
            if at > data.len() {
                return Err(err("gzip: a truncated extra field"));
            }
        }
        if flags & 0x08 != 0 {
            // FNAME: a NUL-terminated name.
            let Some(end) = data[at..].iter().position(|&b| b == 0) else {
                return Err(err("gzip: a truncated file name"));
            };
            at += end + 1;
        }
        if flags & 0x10 != 0 {
            // FCOMMENT: a NUL-terminated comment.
            let Some(end) = data[at..].iter().position(|&b| b == 0) else {
                return Err(err("gzip: a truncated comment"));
            };
            at += end + 1;
        }
        if flags & 0x02 != 0 {
            // FHCRC: two bytes.
            at += 2;
        }
        if at > data.len() {
            return Err(err("gzip: a truncated header"));
        }
        let (decoded, consumed) = inflate(&data[at..])?;
        let trailer = at + consumed;
        if trailer + 8 > data.len() {
            return Err(err("gzip: a truncated trailer"));
        }
        let want_crc = u32::from_le_bytes(
            data[trailer..trailer + 4]
                .try_into()
                .map_err(|_| err("gzip: a truncated trailer"))?,
        );
        let want_len = u32::from_le_bytes(
            data[trailer + 4..trailer + 8]
                .try_into()
                .map_err(|_| err("gzip: a truncated trailer"))?,
        );
        if crc32(&decoded) != want_crc {
            return Err(err("gzip: a member whose CRC disagrees"));
        }
        if decoded.len() as u32 != want_len {
            return Err(err("gzip: a member whose length disagrees"));
        }
        out.extend_from_slice(&decoded);
        if out.len() > DECOMPRESSED_CAP {
            return Err(err("deflate: output past 1 GiB"));
        }
        pos = trailer + 8;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW: &[u8] = b"hello world, hello deflate!";

    // zlib level 6, raw deflate, of RAW (fixed Huffman).
    const FIXED: &[u8] = &[
        203, 72, 205, 201, 201, 87, 40, 207, 47, 202, 73, 209, 81, 200, 0, 115, 82, 82, 211, 114,
        18, 75, 82, 21, 1,
    ];

    // zlib level 6, raw deflate, of "The quick brown fox..." x40
    // (dynamic Huffman).
    const DYNAMIC: &[u8] = &[
        11, 201, 72, 85, 40, 44, 205, 76, 206, 86, 72, 42, 202, 47, 207, 83, 72, 203, 175, 80, 200,
        42, 205, 45, 40, 86, 200, 47, 75, 45, 82, 40, 1, 74, 231, 36, 86, 85, 42, 164, 228, 167,
        235, 41, 132, 140, 42, 30, 85, 60, 170, 120, 84, 241, 168, 226, 81, 197, 195, 75, 49, 0,
    ];

    // zlib level 0, raw deflate, of RAW (a stored block).
    const STORED: &[u8] = &[
        1, 27, 0, 228, 255, 104, 101, 108, 108, 111, 32, 119, 111, 114, 108, 100, 44, 32, 104, 101,
        108, 108, 111, 32, 100, 101, 102, 108, 97, 116, 101, 33,
    ];

    // gzip of RAW (mtime 0, one member).
    const GZIP: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 203, 72, 205, 201, 201, 87, 40, 207, 47, 202, 73, 209,
        81, 200, 0, 115, 82, 82, 211, 114, 18, 75, 82, 21, 1, 11, 128, 238, 41, 27, 0, 0, 0,
    ];

    #[test]
    fn inflate_fixed_huffman_round_trips() {
        let (out, consumed) = inflate(FIXED).unwrap();
        assert_eq!(out, RAW);
        assert_eq!(consumed, FIXED.len());
    }

    #[test]
    fn inflate_dynamic_huffman_round_trips() {
        let (out, consumed) = inflate(DYNAMIC).unwrap();
        assert_eq!(
            out,
            b"The quick brown fox jumps over the lazy dog. ".repeat(40)
        );
        assert_eq!(consumed, DYNAMIC.len());
    }

    #[test]
    fn inflate_stored_block_round_trips() {
        let (out, consumed) = inflate(STORED).unwrap();
        assert_eq!(out, RAW);
        assert_eq!(consumed, STORED.len());
    }

    #[test]
    fn inflate_rejects_a_reserved_block_type() {
        // bfinal=1, btype=3.
        assert!(inflate(&[0b0000_0111]).is_err());
    }

    #[test]
    fn inflate_rejects_a_truncated_stream() {
        assert!(inflate(&FIXED[..10]).is_err());
    }

    #[test]
    fn inflate_rejects_a_distance_past_the_output() {
        // A prefix of the dynamic fixture decodes literals, then
        // runs out of input mid-match: the error path, not a
        // silent short output.
        assert!(inflate(&DYNAMIC[..30]).is_err());
    }

    #[test]
    fn gunzip_decodes_one_member_and_checks_it() {
        assert_eq!(gunzip(GZIP).unwrap(), RAW);
    }

    #[test]
    fn gunzip_decodes_concatenated_members() {
        let mut two = GZIP.to_vec();
        two.extend_from_slice(GZIP);
        let mut want = RAW.to_vec();
        want.extend_from_slice(RAW);
        assert_eq!(gunzip(&two).unwrap(), want);
    }

    #[test]
    fn gunzip_rejects_a_bad_crc() {
        let mut bad = GZIP.to_vec();
        let last_crc = bad.len() - 8;
        bad[last_crc] ^= 0xFF;
        assert!(gunzip(&bad).is_err());
    }

    #[test]
    fn gunzip_rejects_trailing_garbage() {
        let mut bad = GZIP.to_vec();
        bad.extend_from_slice(b"not gzip");
        assert!(gunzip(&bad).is_err());
    }

    #[test]
    fn gunzip_rejects_a_non_gzip_member() {
        assert!(gunzip(b"hello world").is_err());
    }

    #[test]
    fn crc32_matches_the_known_vector() {
        assert_eq!(crc32(b"hello world, hello deflate!"), 0x29EE_800B);
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }
}
