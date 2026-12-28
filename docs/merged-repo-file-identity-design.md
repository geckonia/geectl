# Bounded per-file identity read — design

## Problem

A merged-repo target row's files carry path and kind only:
filelists reports nothing else and primary carries no
per-file digest, link target, mode, or owner, so target
`RepoFile` identity fields are `None` by design. A candidate
file co-owned by a co-installable survivor therefore cannot
be judged identical or different on carried metadata; the
consumer keeps that bucket Unknown, fail-closed. One-sided
identity proves neither verdict, and no judgement invented
over it is acceptable.

The fix is a bounded per-file identity read for co-owning
survivors only, never the whole repository: fetch the RPM
header of each overlapping survivor and fill digest, link
target, mode, and owner for its rows from that header, the
same source the candidate side already reads.

## What is settled

- **Selection is path overlap, planned before any fetch.**
  Candidate paths (usrmerge aliases included: `/bin`,
  `/sbin`, `/lib`, `/lib64` against their `/usr` forms, both
  directions, leading component only) are matched against
  target filelists paths. Which overlapping rows are
  co-owning survivors — co-installable, not obsoleted,
  conflicting, or replaced by the candidate — is the judge's
  knowledge, applied by the caller; the planner does not
  guess it.
- **The plan is capped and refuses whole past the cap.** A
  truncated selection read as the whole co-owner set would
  judge the unplanned remainder on missing identity. The
  caller supplies the cap; past it the read is an error,
  never a partial fill.
- **Binding material is retained from primary.** Each target
  row keeps its pkgid with the checksum type it is spelled
  in (`sha256`/`sha512` only, `pkgid="YES"` required), its
  location href (a plain relative path: no scheme, leading
  slash, backslash, or `..`/empty segment), and its declared
  package size when the row carries one. Missing or
  malformed binding material is malformed metadata, refused
  at parse, never a row fetched on trust. The pkgid value's
  hex shape is checked where it is verified against the
  fetched bytes; a value that is not the stated digest type's
  hex can never verify and fails there, closed. None of this is
  public surface yet: `RepoBinary` stays the judged row.
- **Href resolution reuses the repodata rule.** The location
  href resolves against the source base URL under the same
  same-origin, under-base-path, no-query/fragment check the
  repomd hrefs pass; a href that resolves elsewhere is an
  error, never a fetch.
- **Identity comes from the header, cross-checked.** The
  fetched header must name the row's name, arch, and EVR and
  carry the row's file paths, the same cross-check the
  candidate side passes against fileinfo; a disagreement is
  malformed metadata, never a first-wins fill. Filled rows
  use the candidate side's normalisation (ghost handling,
  empty digest/link/owner as `None`, mode as octal with type
  bits).
- **No unbounded download.** Every fetch is capped during
  the stream, per binary and in total, checked against the
  declared package size before the download starts when one
  is carried. A binary past its cap is an error, never a
  partial header read as identity.

## Decisions

1. **Whole-file verification.** The pkgid is a whole-file
   checksum, so the fetch downloads the whole survivor RPM
   and verifies it against the pkgid before reading its
   header; the header is then bound to the snapshot row
   exactly. A header-range fetch cannot verify the pkgid and
   is not used. Caps: at most 64 co-owning RPMs per cell, at
   most 2 GiB per RPM, at most 8 GiB across the cell, each
   enforced during the stream and against the declared
   package size before the download starts when one is
   carried.
2. **Past-cap behaviour is refusal whole.** Past the count
   cap the planner refuses, and a survivor past a byte cap
   is an error: the cell read fails rather than returning a
   partial fill a judge could read as the whole co-owner
   set. There is no unplanned-remainder report.
3. **Candidate-only cache-hit path stays Unknown.** A cached
   target index carries no per-file co-owner identity, so a
   co-owned file judged from the cache stays undecided,
   fail-closed, until the consumer re-reads the merged cell.
   Storing identity at index build (a whole-repository fetch)
   and a two-pass re-read leaf are both rejected for now.
4. **Digest algorithm is a stated precondition.**
   `RepoFile.digest` carries no algorithm tag and no group
   field on either side. Comparing candidate and survivor
   digests assumes both headers record the same
   `FILEDIGESTALGO`; nothing carried proves it, and a
   consumer that cannot accept that precondition keeps the
   bucket Unknown. Carrying the algorithm is a later leaf if
   a consumer needs it.
