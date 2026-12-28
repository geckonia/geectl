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

## Open decisions

These change consumer-visible semantics, so they are decided
before the fetch leaf lands, not invented in it:

1. **Whole-file verification or header-range fetch?** The
   pkgid is a whole-file checksum: verifying it means
   downloading the whole survivor RPM (capped), which binds
   the header to the snapshot row exactly. A `Range` fetch of
   the header alone is far cheaper for large co-owners but
   cannot verify the pkgid; binding then rests on the href
   plus the header cross-checks above, and a server ignoring
   `Range` must still be capped mid-stream. Which binding is
   required, and at what per-binary and total byte caps?
2. **Past-cap behaviour.** The planner refuses whole past
   its count cap. Is that the consumer contract (the cell
   read errors), or does the leaf report the unplanned
   remainder so the judge keeps exactly those rows Unknown
   while judging the planned ones? The same question applies
   to a survivor past the byte cap.
3. **Candidate-only cache-hit path.** A consumer judging
   from a cached target index holds no target filelists, so
   overlap cannot be computed on that path. Options: store
   per-file identity at index build (a whole-repository
   fetch, against the bounded rule), a two-pass leaf that
   takes candidate paths beside the snapshot identity and
   re-reads repodata to plan and fetch survivors only, or
   co-owned stays Unknown on cache hits, stated in the leaf
   contract. Which one?
4. **Digest algorithm and group.** `RepoFile.digest` carries
   no algorithm tag and there is no group field. Header
   digests are comparable only within one
   `FILEDIGESTALGO`; candidate and survivor headers normally
   agree, but nothing carried proves it. Carry the algorithm
   (and group) on `RepoFile`, refuse a non-default algorithm
   at read, or state same-algorithm as a judged precondition?

Until these are decided, target identity stays `None` and
the bucket stays Unknown; the retained binding material and
the capped planner are the first slice, with no fetch and no
public API change.
