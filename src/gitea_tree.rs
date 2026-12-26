//! Git-tree views for the source-vs-base validator registry: the
//! effective package of a Gitea pull request's head and base trees,
//! so the registry runs over the pull request's own files instead
//! of the OBS package synced from the base branch.
//!
//! A view is the package root's files: `.spec`/`.changes`
//! contents ride, every other file is name-only — exactly the
//! [`EffectivePackage`] shape the filing check and the precommit
//! gate build from their own reads. The head view also carries
//! the byte-judged files' raw bytes (patches, zips, signatures,
//! keyrings) and every listed file a detached signature signs,
//! so the byte-content check judges the pull request — signature
//! verification included — instead of skipping for want of
//! bytes; the base view carries none — the check judges the new
//! side, and base bytes nobody judges must not fail the run. A
//! symlinked byte file is never read (its blob is link text):
//! its name stays in the view and the check reports it skipped,
//! and a signed payload that cannot be carried under the bound
//! is omitted the same way, like the local byte load. The tree
//! read is one
//! non-recursive `repo_tree_complete` of the package root per side — the
//! commit tree, or the scmsync `?subdir=` walked down — plus one
//! capped `repo_blob_capped` per spec/changes file
//! (and per byte file on the head), read by blob ID under
//! the view's remaining budget — except a listing the
//! caller will skip, which reads no blob at all: the
//! listing is classified first; a truncated
//! listing refuses, never a partial view. A `_link` at the package
//! root skips the check: a link expands only through an OBS read,
//! and the sync path still covers it post-merge. A root with no
//! `.spec` skips the check too: the package is not at that root,
//! and a verdict over the wrong files would be worse than no verdict.

use crate::error::{ErrorKind, GeectlError};
use crate::gitea::{GiteaClient, GiteaTree};
use crate::text::decode_package_text;
use crate::validators::{
    CommittedFiles, EffectivePackage, MAX_REMOTE_BYTE_BYTES, MAX_REMOTE_BYTE_FILES,
    MAX_VALIDATOR_FILE_BYTES, RetainedByteBudget, is_byte_judged_file, signed_payload_names,
};
use std::collections::{HashMap, HashSet};

/// The blob-read limit for one tree view: past this many
/// spec/changes blobs the view refuses before reading any of
/// them. A package root carries one spec and one changes file,
/// occasionally a few specs; 64 is far past any real package
/// and small enough to bound the work.
const MAX_TREE_BLOB_READS: usize = 64;

/// The total content budget for one tree view: the combined
/// decoded bytes of the spec/changes blobs it retains. A spec
/// is kilobytes and a changes file can reach megabytes over a
/// long history; 10 MiB total is far past any real package and
/// far below the per-read response cap, so the combined retained
/// bytes stay bounded. The budget is per view: the head and the
/// base each get their own. The byte files ride the shared
/// remote-view budget (`MAX_REMOTE_BYTE_FILES` /
/// `MAX_REMOTE_BYTE_BYTES`) instead, like the filing view.
const MAX_TREE_CONTENT_BYTES: usize = 10 * 1024 * 1024;

/// One side of a Gitea pull request as the validators read it:
/// the effective package at the package root, with the committed
/// side the source-URL scan reads against.
#[derive(Debug)]
pub(crate) struct GiteaTreeView {
    /// The effective package at the package root.
    pub(crate) package: EffectivePackage,
    /// The committed side for the source-URL scan.
    pub(crate) committed: TreeCommitted,
    /// The spec/changes files at the package root that are
    /// symlinks: named in the view, never read — a symlink's blob
    /// is its link text, not the file's content, so the caller
    /// skips the run rather than judging without the content.
    symlink_content: Vec<String>,
    /// The regular spec/changes blobs to fetch, as (name, blob
    /// SHA) pairs: filled by the listing build, drained by a
    /// successful blob fetch — a listing view carries names only
    /// until the caller decides it will not skip. A failed fetch
    /// leaves the list intact, so a retry fetches the contents
    /// instead of returning success over an unfetched view.
    pending: Vec<(String, String)>,
    /// The regular byte blobs to fetch: drained only by a
    /// successful fetch that carries file bytes (the head
    /// side), so a base fetch leaves them unread and a later
    /// carrying fetch still reads them. A symlinked byte file
    /// is never listed here — its blob is link text — and
    /// stays name-only, reported skipped by the byte check.
    pending_bytes: Vec<ByteBlob>,
}

/// Whether a package-root file carries content in the view: the
/// `.spec`/`.changes` files, matched case-insensitively, like the
/// effective package itself.
fn carries_content(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".spec") || lower.ends_with(".changes")
}

/// One regular byte blob to fetch on the carrying side: a
/// byte-judged file, whose bytes the check judges and whose
/// read refuses past the bound, or a signed payload only
/// verification reads (`required` false), which is omitted —
/// reported skipped — when it cannot be carried under the
/// bound, like the local byte load omits a payload it cannot
/// read.
#[derive(Debug)]
struct ByteBlob {
    name: String,
    sha: String,
    size: Option<u64>,
    required: bool,
}

/// One package-root listing as the tree names it, classified
/// before any blob is read: the file names in listing order, the
/// spec/changes files that are symlinks, and the regular
/// spec/changes blobs to fetch. A directory or submodule entry
/// carries no file, and a nested path is not a package file, so
/// neither reaches the classification.
struct ListedTree {
    /// Every package-root file name, in listing order, symlinks included.
    names: Vec<String>,
    /// The spec/changes files at the package root that are symlinks.
    symlink_content: Vec<String>,
    /// The regular spec/changes blobs to fetch: (name, blob SHA), in listing order.
    fetch: Vec<(String, String)>,
    /// The regular byte blobs to fetch, in listing order.
    fetch_bytes: Vec<ByteBlob>,
}

impl ListedTree {
    /// Classify the listing: names, symlinked content, and the
    /// blobs to fetch — no blob read runs here, so a view the
    /// caller will skip never pays for (or fails on) one.
    fn classify(tree: &GiteaTree) -> Self {
        // The package-root entries, in listing order: a
        // directory entry carries no file (its files arrive as
        // separate entries), a submodule is not a file either
        // (its name in the view would read as an unreferenced
        // source file), and a nested path is not a package
        // file, like an OBS listing, so a `tests/` directory
        // never reads as an unreferenced source file — the
        // guard stays for a server that lists deeper than asked.
        let entries: Vec<_> = tree
            .entries
            .iter()
            .filter(|entry| {
                entry.entry_type != "tree"
                    && entry.entry_type != "commit"
                    && !entry.path.contains('/')
            })
            .collect();
        let names: Vec<String> = entries.iter().map(|entry| entry.path.clone()).collect();
        // The signed payloads derive from the listing names
        // alone, before any blob is read, like the local byte
        // load: every listed file a detached signature signs
        // rides the head view, so verification judges the
        // signed bytes instead of reporting them skipped.
        let signed_payloads = signed_payload_names(names.iter().map(String::as_str));
        let mut symlink_content: Vec<String> = Vec::new();
        let mut fetch: Vec<(String, String)> = Vec::new();
        let mut fetch_bytes: Vec<ByteBlob> = Vec::new();
        for entry in entries {
            let relative = entry.path.as_str();
            if entry.entry_type == "blob" && carries_content(relative) {
                if entry.mode == "120000" {
                    // A symlink's blob is its link text, not the
                    // file's content: validating it as a spec or
                    // changelog would judge the target path. The
                    // name stays in the view; the content stays
                    // unread, and the caller skips the run rather
                    // than judging without it.
                    symlink_content.push(relative.to_string());
                } else {
                    fetch.push((relative.to_string(), entry.sha.clone()));
                }
            }
            // A regular byte-judged file's raw bytes ride the
            // head view, and so do a signed payload's — the
            // payload beside its decoded content when it is a
            // spec/changes file, so verification judges the
            // exact signed bytes. A symlinked byte file falls
            // through name-only — link text is not a patch, a
            // zip, a signature, or the signed bytes — and the
            // byte check reports it skipped instead of judging
            // the target path. An entry of unknown type is
            // never read either, the same loud skip.
            let required = is_byte_judged_file(relative);
            if entry.entry_type == "blob"
                && entry.mode != "120000"
                && (required || signed_payloads.contains(relative))
            {
                fetch_bytes.push(ByteBlob {
                    name: relative.to_string(),
                    sha: entry.sha.clone(),
                    size: entry.size,
                    required,
                });
            }
        }
        ListedTree {
            names,
            symlink_content,
            fetch,
            fetch_bytes,
        }
    }

    /// The name-only files: every name except symlinked content,
    /// each with empty content — the files of a view the caller
    /// will skip. In the proceed path the fetched names carry
    /// their contents instead, so the caller filters them out.
    fn name_only_files(&self) -> Vec<(String, String)> {
        self.names
            .iter()
            .filter(|name| !self.symlink_content.iter().any(|link| link == *name))
            .map(|name| (name.clone(), String::new()))
            .collect()
    }
}

impl GiteaTreeView {
    /// Build the listing-only view over one commit SHA: the package
    /// root's own tree — the commit tree, or the scmsync `?subdir=`
    /// walked down one level at a time — classified, with no blob
    /// read at all. The spec/changes files carry empty content
    /// until [`fetch_blobs`] runs: the caller classifies both
    /// sides' listings before fetching either side's blobs, so a
    /// blob error on one side can never mask the skip for the
    /// other. A truncated listing refuses; a subdir with no files
    /// in the tree returns the empty view, and the caller
    /// classifies it: a PR that adds the package directory
    /// validates against no base, one that removes it reaches the
    /// no-spec skip.
    pub(crate) fn build_listing(
        gitea: &GiteaClient,
        owner: &str,
        repo: &str,
        sha: &str,
        subdir: Option<&str>,
    ) -> Result<Self, GeectlError> {
        let subdir = subdir
            .map(|dir| dir.trim_end_matches('/'))
            .filter(|dir| !dir.is_empty());
        let Some(root_sha) = package_root_tree(gitea, owner, repo, sha, subdir)? else {
            return Ok(GiteaTreeView {
                package: EffectivePackage::new(Vec::new()),
                committed: TreeCommitted {
                    names: HashSet::new(),
                    md5s: HashMap::new(),
                },
                symlink_content: Vec::new(),
                pending: Vec::new(),
                pending_bytes: Vec::new(),
            });
        };
        // The strict read errors instead of returning a
        // partial listing, so a returned tree is complete.
        let tree = gitea.repo_tree_complete(owner, repo, &root_sha, false)?;
        // Classify the listing before fetching any blob: the
        // caller skips a linked tree, symlink-only content, or a
        // head with no spec, and an unrelated blob failure must
        // never turn that intended skip into an error — so a
        // listing view carries names only, and no blob read runs
        // for it at all.
        let listed = ListedTree::classify(&tree);
        Ok(GiteaTreeView {
            package: EffectivePackage::new(listed.name_only_files()),
            committed: TreeCommitted {
                names: listed.names.iter().cloned().collect(),
                md5s: HashMap::new(),
            },
            symlink_content: listed.symlink_content,
            pending: listed.fetch,
            pending_bytes: listed.fetch_bytes,
        })
    }

    /// Fetch the spec/changes blobs for a listing the caller will
    /// not skip: the fetched names carry their contents, every
    /// other file stays name-only, and the committed md5s ride as
    /// digests of the fetched blobs' original bytes. With
    /// `carry_file_bytes` (the head side) the byte blobs —
    /// byte-judged files and signed payloads — ride too, as raw
    /// bytes beside the view and as committed md5s; without it
    /// (the base side) they stay unread — the
    /// byte-content check judges the new side, and base bytes
    /// nobody judges must not fail the run. A second call after
    /// a successful fetch is a no-op, so a view is never rebuilt
    /// over fetched contents; a carrying call after a
    /// non-carrying one still fetches the byte blobs, keeping
    /// the contents and md5s already fetched. A failed fetch
    /// leaves the pending lists intact, so a retry fetches the
    /// contents instead of returning success over an unfetched
    /// view. The blob-read counts and the combined retained
    /// bytes are bounded by the shared remote-view budget
    /// (`MAX_REMOTE_BYTE_FILES` / `MAX_REMOTE_BYTE_BYTES`):
    /// byte-judged files past either limit refuse before the
    /// blobs they would retain are read. A byte-judged file
    /// past the validator bound (`MAX_VALIDATOR_FILE_BYTES`,
    /// the local byte load's bound) refuses naming itself — on
    /// the advertised size before the read, and on the fetched
    /// length when the listing advertised none or understated
    /// it. A signed payload only verification reads never
    /// refuses the view: one past the bound, past the remaining
    /// budget, or unreadable is omitted and verification
    /// reports it skipped, like the local byte load omits a
    /// payload it cannot read under the bound.
    pub(crate) fn fetch_blobs(
        &mut self,
        gitea: &GiteaClient,
        owner: &str,
        repo: &str,
        carry_file_bytes: bool,
    ) -> Result<(), GeectlError> {
        let fetch_bytes = carry_file_bytes && !self.pending_bytes.is_empty();
        if self.pending.is_empty() && !fetch_bytes {
            return Ok(());
        }
        // The blob-read counts are known from the listing, so
        // the count refusals run before any blob is read: a view
        // with more files than the validation can hold refuses
        // outright instead of fetching part of it.
        if self.pending.len() > MAX_TREE_BLOB_READS {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "refusing to validate {owner}/{repo}: the package root carries {} spec/changes files, past the {MAX_TREE_BLOB_READS}-blob read limit",
                    self.pending.len()
                ),
            ));
        }
        // Only the byte-judged files count against the read
        // limit: a signed payload past it is omitted below,
        // never a refusal over a file only verification reads.
        let required_bytes = self
            .pending_bytes
            .iter()
            .filter(|blob| blob.required)
            .count();
        if fetch_bytes && required_bytes > MAX_REMOTE_BYTE_FILES {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "refusing to validate {owner}/{repo}: the package root carries {required_bytes} byte-judged files, past the {MAX_REMOTE_BYTE_FILES}-blob read limit"
                ),
            ));
        }
        // The advertised byte sizes bound the read before it
        // runs: one byte-judged file past the validator bound,
        // or the judged set past the retained-bytes budget,
        // refuses without fetching a byte blob. A listing that
        // advertises no size is judged on the fetched length
        // below. Signed payloads charge nothing here: they are
        // carried only into the budget the judged files leave.
        if fetch_bytes {
            let bound = MAX_VALIDATOR_FILE_BYTES as u64;
            let mut advertised =
                RetainedByteBudget::new(MAX_REMOTE_BYTE_FILES, MAX_REMOTE_BYTE_BYTES);
            for blob in self.pending_bytes.iter().filter(|blob| blob.required) {
                if let Some(size) = blob.size {
                    if size > bound {
                        return Err(GeectlError::new(
                            ErrorKind::ContentTooLarge,
                            format!(
                                "refusing to validate {owner}/{repo}: the {:?} blob is {size} bytes, past the {bound}-byte validator bound",
                                blob.name
                            ),
                        ));
                    }
                    advertised.charge(&blob.name, size as usize)?;
                }
            }
        }
        let mut budget = RetainedByteBudget::new(usize::MAX, MAX_TREE_CONTENT_BYTES);
        let mut files: Vec<(String, String)> = Vec::new();
        let mut md5s: HashMap<String, String> = self.committed.md5s.clone();
        for (name, sha) in &self.pending {
            // The read runs capped at the remaining budget: an
            // oversized blob refuses during the read, not after
            // a whole download charged after the fact. The cap
            // is on the blob's bytes while the charge below is
            // on the decoded text, so a blob whose text would
            // shrink under the budget still refuses at the
            // read — the bounded read is the point. A spent
            // budget still reads one byte, so an empty blob
            // charges cleanly and a non-empty one refuses at
            // the charge with the same budget refusal.
            let bytes = gitea
                .repo_blob_capped(owner, repo, sha, budget.remaining_bytes().max(1))
                .map_err(|e| {
                    if e.kind() == ErrorKind::ContentTooLarge {
                        budget.refusal(name)
                    } else {
                        e
                    }
                })?;
            let content = decode_tree_text(name, &bytes)?;
            // The byte budget is charged before the content is
            // retained: a blob that would push the view past the
            // budget refuses instead of accumulating. The charge
            // is the decoded text alone: the committed side keeps
            // only the blob's md5, computed from the original
            // bytes, so the text is retained once.
            budget.charge(name, content.len())?;
            md5s.insert(name.clone(), format!("{:x}", md5::compute(&bytes)));
            files.push((name.clone(), content));
        }
        let mut file_bytes: Vec<(String, Vec<u8>)> = Vec::new();
        if fetch_bytes {
            let bound = MAX_VALIDATOR_FILE_BYTES;
            let mut byte_budget =
                RetainedByteBudget::new(MAX_REMOTE_BYTE_FILES, MAX_REMOTE_BYTE_BYTES);
            // The byte-judged files first, in listing order:
            // they charge the budget hard, and a signed payload
            // is carried only into what they leave, so a payload
            // can never push a judged file past the budget.
            for blob in self.pending_bytes.iter().filter(|blob| blob.required) {
                // The read runs capped at the remaining byte
                // budget, like the spec/changes reads: a
                // size-less listing cannot pull a blob whole
                // only for the charge to refuse it after.
                let remaining = byte_budget.remaining_bytes();
                let bytes = gitea
                    .repo_blob_capped(owner, repo, &blob.sha, remaining.max(1))
                    .map_err(|e| {
                        if e.kind() == ErrorKind::ContentTooLarge {
                            if remaining >= bound {
                                GeectlError::new(
                                    ErrorKind::ContentTooLarge,
                                    format!(
                                        "refusing to validate {owner}/{repo}: the {:?} blob is past the {bound}-byte validator bound",
                                        blob.name
                                    ),
                                )
                            } else {
                                byte_budget.refusal(&blob.name)
                            }
                        } else {
                            e
                        }
                    })?;
                if bytes.len() > bound {
                    return Err(GeectlError::new(
                        ErrorKind::ContentTooLarge,
                        format!(
                            "refusing to validate {owner}/{repo}: the {:?} blob is {} bytes, past the {bound}-byte validator bound",
                            blob.name,
                            bytes.len()
                        ),
                    ));
                }
                byte_budget.charge(&blob.name, bytes.len())?;
                md5s.insert(blob.name.clone(), format!("{:x}", md5::compute(&bytes)));
                file_bytes.push((blob.name.clone(), bytes));
            }
            for blob in self.pending_bytes.iter().filter(|blob| !blob.required) {
                // A payload the listing already sizes past the
                // bound or the remaining budget is never read,
                // and neither is one past the file budget.
                if byte_budget.remaining_files() == 0
                    || blob
                        .size
                        .is_some_and(|size| size > byte_budget.remaining_bytes() as u64)
                {
                    continue;
                }
                // A payload that cannot be read is omitted, not
                // a refusal: verification reports the signed
                // file skipped, like the local byte load.
                let Ok(bytes) = gitea.repo_blob_capped(
                    owner,
                    repo,
                    &blob.sha,
                    byte_budget.remaining_bytes().min(bound).max(1),
                ) else {
                    continue;
                };
                if bytes.len() > bound || !byte_budget.try_charge(bytes.len()) {
                    continue;
                }
                md5s.insert(blob.name.clone(), format!("{:x}", md5::compute(&bytes)));
                file_bytes.push((blob.name.clone(), bytes));
            }
        }
        for (name, content) in self.package.files() {
            if !self.pending.iter().any(|(fetch, _)| fetch == name) {
                files.push((name.clone(), content.clone()));
            }
        }
        self.package = EffectivePackage::new(files).with_file_bytes(file_bytes);
        self.committed.md5s = md5s;
        // Only a successful fetch drains the pending lists: a
        // failed fetch leaves them intact, so a retry fetches
        // the contents instead of returning success over an
        // unfetched view. A non-carrying fetch leaves the byte
        // list pending for a later carrying one.
        self.pending.clear();
        if carry_file_bytes {
            self.pending_bytes.clear();
        }
        Ok(())
    }

    /// Whether the view carries a `_link` at the package root: a
    /// linked package, whose check skips — the link expands only
    /// through an OBS read.
    pub(crate) fn has_link(&self) -> bool {
        self.package.names().contains(&"_link")
    }

    /// Whether the view carries a `.spec` file at the package
    /// root: without one the package is not at this root — on a
    /// multi-package repo the run would judge the wrong files —
    /// so the check skips instead of rendering a verdict.
    pub(crate) fn has_spec(&self) -> bool {
        self.package
            .names()
            .iter()
            .any(|name| name.to_ascii_lowercase().ends_with(".spec"))
    }

    /// The spec/changes files at the package root that are
    /// symlinks: named in the view, never read — link text is not
    /// a spec or changelog, so the caller skips the run rather
    /// than judging without the file's content.
    pub(crate) fn symlink_content(&self) -> &[String] {
        &self.symlink_content
    }
}

/// The tree SHA of the package root: the commit itself, or the
/// scmsync `?subdir=` walked down one level at a time through
/// non-recursive listings, so an unrelated subtree can never make
/// the package's own listing truncate. `None` when a subdir
/// component is missing or is not a directory — the package is
/// not in the tree at that subdir, which the caller reads as an
/// empty view. A truncated listing at any level refuses, like the
/// package root's own: an incomplete listing must never read as a
/// complete view.
fn package_root_tree(
    gitea: &GiteaClient,
    owner: &str,
    repo: &str,
    sha: &str,
    subdir: Option<&str>,
) -> Result<Option<String>, GeectlError> {
    let Some(subdir) = subdir else {
        return Ok(Some(sha.to_string()));
    };
    let mut current = sha.to_string();
    for component in subdir.split('/') {
        let tree = gitea.repo_tree_complete(owner, repo, &current, false)?;
        let Some(entry) = tree
            .entries
            .iter()
            .find(|entry| entry.path == component && entry.entry_type == "tree")
        else {
            return Ok(None);
        };
        current = entry.sha.clone();
    }
    Ok(Some(current))
}

/// Decode a pinned blob's bytes like `ObsClient::cat_text`
/// decodes a package file: a `.changes` file transcodes legacy
/// bytes, a `.spec` file reads lossy, any other file stays strict
/// — the tree read accepts what the filing path accepts. Only
/// spec/changes contents are ever fetched, so the strict arm is
/// unreachable in practice; it refuses rather than guessing, like
/// the filing read.
fn decode_tree_text(name: &str, bytes: &[u8]) -> Result<String, GeectlError> {
    decode_package_text(name, bytes).map_err(|error| {
        GeectlError::new(
            crate::text::decode_error_kind(error),
            format!("{name:?} {error}"),
        )
    })
}

/// The committed side of a git-tree view for the source-URL scan:
/// presence from the entry names, md5s only for the text files
/// already fetched. A tarball is committed but unhashable here —
/// the tree carries blob SHAs, not md5s, and fetching a tarball to
/// hash it would break the registry's no-tarball-read rule — so
/// its md5 is `None`, and the scan reports the download skipped
/// for want of a committed md5, never as a file that is not
/// committed.
#[derive(Debug)]
pub(crate) struct TreeCommitted {
    names: HashSet<String>,
    /// The md5 of each fetched text file, hex-encoded: computed
    /// from the blob's original bytes, never from the decoded
    /// text — the source-URL scan compares it against the md5 of
    /// a downloaded file, so character decoding must not change
    /// it. The committed side stores digests only, never the text
    /// itself: the decoded text lives in the effective package
    /// alone, so the content budget charges exactly what the view
    /// retains.
    md5s: HashMap<String, String>,
}

impl CommittedFiles for TreeCommitted {
    fn md5(&self, name: &str) -> Result<Option<String>, opensuse_source_validator::error::Error> {
        Ok(self.md5s.get(name).cloned())
    }

    fn contains(&self, name: &str) -> bool {
        self.names.contains(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Credentials;
    use crate::obs::test_support::FakeHttp;

    /// The full view in one call, for tests: the listing,
    /// classified, with blobs fetched unless the caller would
    /// skip it — the production caller splits the two phases
    /// across the two sides instead.
    fn build(
        gitea: &GiteaClient,
        owner: &str,
        repo: &str,
        sha: &str,
        subdir: Option<&str>,
        skip_on_no_spec: bool,
    ) -> Result<GiteaTreeView, GeectlError> {
        let mut view = GiteaTreeView::build_listing(gitea, owner, repo, sha, subdir)?;
        if view.has_link()
            || !view.symlink_content().is_empty()
            || (skip_on_no_spec && !view.has_spec())
        {
            return Ok(view);
        }
        view.fetch_blobs(gitea, owner, repo, true)?;
        Ok(view)
    }

    /// A Gitea client over canned responses, like the `gitea` tests'
    /// own client: the configured instance, bearer token.
    fn client(http: &dyn crate::http::HttpClient) -> GiteaClient<'_> {
        GiteaClient::new(
            http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap()
    }

    /// A tree JSON body over the given entries: `path`, `type`,
    /// `sha`, `mode` quadruples, in server order.
    fn tree_json(entries: &[(&str, &str, &str, &str)], truncated: bool) -> String {
        let mut body =
            String::from("{\"sha\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", \"tree\": [");
        for (index, (path, entry_type, sha, mode)) in entries.iter().enumerate() {
            if index > 0 {
                body.push(',');
            }
            body.push_str(&format!(
                "{{\"path\": \"{path}\", \"mode\": \"{mode}\", \"type\": \"{entry_type}\", \"sha\": \"{sha}\"}}"
            ));
        }
        body.push_str(&format!("], \"truncated\": {truncated}}}"));
        body
    }

    const HEAD_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn tree_url(owner: &str, repo: &str) -> String {
        tree_url_for(owner, repo, HEAD_SHA)
    }

    fn tree_url_for(owner: &str, repo: &str, sha: &str) -> String {
        format!("https://src.opensuse.org/api/v1/repos/{owner}/{repo}/git/trees/{sha}")
    }

    fn blob_url(owner: &str, repo: &str, sha: &str) -> String {
        format!("https://src.opensuse.org/api/v1/repos/{owner}/{repo}/git/blobs/{sha}")
    }

    /// A blob JSON body over the given text: the blob SHA, the
    /// base64 content, and the `base64` encoding, like Gitea
    /// answers.
    fn blob_json(sha: &str, content: &str) -> String {
        blob_bytes_json(sha, content.as_bytes())
    }

    /// A blob JSON body over the given bytes: the base64 content
    /// carries the raw bytes, so a legacy-encoded file is canned
    /// exactly.
    fn blob_bytes_json(sha: &str, bytes: &[u8]) -> String {
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        format!(
            "{{\"sha\": \"{sha}\", \"size\": {}, \"content\": \"{encoded}\", \"encoding\": \"base64\"}}",
            bytes.len()
        )
    }

    const SPEC: &str = "Name:           foo\nVersion:        2.0\nLicense:        GPL-3.0-only\nSource0:        foo-2.0.tar.gz\n%changelog\n";
    const CHANGES: &str = "-------------------------------------------------------------------\nMon Nov 23 00:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n\n";

    #[test]
    fn build_reads_spec_and_changes_contents() {
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                        (
                            "foo.changes",
                            "blob",
                            "cccccccccccccccccccccccccccccccccccccccc",
                            "100644",
                        ),
                        (
                            "foo-2.0.tar.gz",
                            "blob",
                            "dddddddddddddddddddddddddddddddddddddddd",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "cccccccccccccccccccccccccccccccccccccccc",
                ),
                &blob_json("cccccccccccccccccccccccccccccccccccccccc", CHANGES),
            );
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        assert_eq!(
            view.package.names(),
            vec!["foo-2.0.tar.gz", "foo.changes", "foo.spec"]
        );
        assert_eq!(
            view.package
                .files()
                .iter()
                .find(|(name, _)| name == "foo.spec")
                .map(|(_, content)| content.as_str()),
            Some(SPEC)
        );
        assert!(!view.has_link());
        // The tarball is committed but carries no md5 on a tree.
        assert!(view.committed.contains("foo-2.0.tar.gz"));
        assert_eq!(view.committed.md5("foo-2.0.tar.gz").unwrap(), None);
        // A fetched text file does carry its md5.
        assert_eq!(
            view.committed.md5("foo.spec").unwrap(),
            Some(format!("{:x}", md5::compute(SPEC.as_bytes())))
        );
    }

    #[test]
    fn build_carries_byte_judged_file_bytes() {
        // A patch blob rides beside the name-only view: the
        // byte-content check judges the head bytes, and the
        // committed side carries the patch md5 like a fetched
        // spec. The tarball stays name-only and unread.
        let patch = "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-old\n+new\n";
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                        (
                            "fix.patch",
                            "blob",
                            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                            "100644",
                        ),
                        (
                            "foo-2.0.tar.gz",
                            "blob",
                            "dddddddddddddddddddddddddddddddddddddddd",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                ),
                &blob_json("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", patch),
            );
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        assert_eq!(view.package.file_bytes("fix.patch"), Some(patch.as_bytes()));
        assert_eq!(view.package.file_bytes("foo-2.0.tar.gz"), None);
        assert_eq!(
            view.committed.md5("fix.patch").unwrap(),
            Some(format!("{:x}", md5::compute(patch.as_bytes())))
        );
    }

    #[test]
    fn build_keeps_a_symlinked_patch_unjudged() {
        // A symlinked patch is never read — its blob is link
        // text, not a diff — and the name stays in the view, so
        // the byte-content check reports the file skipped
        // instead of passing it silently.
        use crate::validators::{ByteContentValidator, SourceValidator, ValidationCtx};
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                        (
                            "fix.patch",
                            "blob",
                            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                            "120000",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            );
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        assert!(view.package.names().contains(&"fix.patch"));
        assert_eq!(view.package.file_bytes("fix.patch"), None);
        assert_eq!(
            ByteContentValidator.skipped(&view.package, None, ValidationCtx::default()),
            vec![
                "skipped: byte-content: fix.patch: the view carries no bytes for this file"
                    .to_string()
            ]
        );
    }

    /// A tree JSON body whose entries carry sizes: the
    /// oversized and budget refusals read the advertised size
    /// before any blob is fetched.
    fn tree_json_sized(entries: &[(&str, &str, u64)]) -> String {
        let mut body =
            String::from("{\"sha\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", \"tree\": [");
        for (index, (path, sha, size)) in entries.iter().enumerate() {
            if index > 0 {
                body.push(',');
            }
            body.push_str(&format!(
                "{{\"path\": \"{path}\", \"mode\": \"100644\", \"type\": \"blob\", \"size\": {size}, \"sha\": \"{sha}\"}}"
            ));
        }
        body.push_str("], \"truncated\": false}");
        body
    }

    #[test]
    fn build_refuses_an_oversized_byte_judged_blob() {
        // A patch past the validator bound refuses before its
        // blob is read, naming the file: the same bound the
        // local byte load applies. No patch blob is stubbed, so
        // a read would fail differently.
        let oversized = crate::changelog::validate::MAX_VALIDATOR_FILE_BYTES as u64 + 1;
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json_sized(&[
                    ("foo.spec", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 100),
                    (
                        "fix.patch",
                        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                        oversized,
                    ),
                ]),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            );
        let err = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ContentTooLarge);
        assert!(err.to_string().contains("fix.patch"), "{err}");
    }

    #[test]
    fn build_refuses_byte_blobs_past_the_total_budget() {
        // Two patches each inside the per-file bound but past
        // the retained-bytes budget together refuse before any
        // patch blob is read.
        let each = 60 * 1024 * 1024;
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json_sized(&[
                    ("foo.spec", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 100),
                    ("a.patch", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", each),
                    ("b.patch", "ffffffffffffffffffffffffffffffffffffffff", each),
                ]),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            );
        let err = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("budget"), "{err}");
    }

    #[test]
    fn build_refuses_too_many_byte_judged_blobs() {
        // Past the byte-blob read limit the view refuses before
        // reading any of them, like the spec/changes limit.
        let mut owned: Vec<(String, String, String, String)> = vec![(
            "foo.spec".to_string(),
            "blob".to_string(),
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            "100644".to_string(),
        )];
        for index in 0..513 {
            owned.push((
                format!("fix-{index}.patch"),
                "blob".to_string(),
                "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string(),
                "100644".to_string(),
            ));
        }
        let entries: Vec<(&str, &str, &str, &str)> = owned
            .iter()
            .map(|(path, entry_type, sha, mode)| {
                (
                    path.as_str(),
                    entry_type.as_str(),
                    sha.as_str(),
                    mode.as_str(),
                )
            })
            .collect();
        let http =
            FakeHttp::new().with_get(&tree_url("openSUSE", "geectl"), &tree_json(&entries, false));
        let err = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("512-blob read limit"), "{err}");
    }

    /// The minisign-verify crate's documented test vector: the
    /// key, and the signature over the payload `test`.
    const MINISIG_KEY: &[u8] =
        b"untrusted comment: minisign public key\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n";
    const MINISIG_SIG: &[u8] = b"untrusted comment: signature from minisign secret key\nRUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\ntrusted comment: timestamp:1633700835\tfile:test\tprehashed\nwLMDjy9FLAuxZ3q4NlEvkgtyhrr0gtTu6KC4KBJdITbbOeAi1zBIYo0v4iTgt8jJpIidRJnp94ABQkJAgAooBQ==\n";

    /// A head tree carrying a signed tarball: the payload in
    /// `payload_mode`, its `.minisig`, and the keyring. The
    /// payload blob is stubbed only when `stub_payload`, so a
    /// read of a payload that must stay unread fails the test.
    fn signed_payload_http(payload: &[u8], payload_mode: &str, stub_payload: bool) -> FakeHttp {
        let mut http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                        (
                            "foo-2.0.tar.gz",
                            "blob",
                            "dddddddddddddddddddddddddddddddddddddddd",
                            payload_mode,
                        ),
                        (
                            "foo-2.0.tar.gz.minisig",
                            "blob",
                            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                            "100644",
                        ),
                        (
                            "foo.keyring",
                            "blob",
                            "ffffffffffffffffffffffffffffffffffffffff",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                ),
                &blob_bytes_json("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", MINISIG_SIG),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "ffffffffffffffffffffffffffffffffffffffff",
                ),
                &blob_bytes_json("ffffffffffffffffffffffffffffffffffffffff", MINISIG_KEY),
            );
        if stub_payload {
            http = http.with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "dddddddddddddddddddddddddddddddddddddddd",
                ),
                &blob_bytes_json("dddddddddddddddddddddddddddddddddddddddd", payload),
            );
        }
        http
    }

    #[test]
    fn build_carries_the_signed_payload_and_verifies_it() {
        // The signed tarball's bytes ride the head view beside
        // the signature and keyring, like the local byte load:
        // verification judges instead of reporting the signed
        // file skipped for want of bytes — a valid signature
        // passes clean, a tampered payload refuses.
        use crate::validators::{ByteContentValidator, SourceValidator, ValidationCtx};
        let http = signed_payload_http(b"test", "100644", true);
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        assert_eq!(
            view.package.file_bytes("foo-2.0.tar.gz"),
            Some(b"test".as_slice())
        );
        assert!(
            ByteContentValidator
                .validate(&view.package, None, ValidationCtx::default())
                .is_empty()
        );
        assert!(
            ByteContentValidator
                .skipped(&view.package, None, ValidationCtx::default())
                .is_empty(),
            "no byte-content skip: {:?}",
            ByteContentValidator.skipped(&view.package, None, ValidationCtx::default())
        );
        let http = signed_payload_http(b"tampered", "100644", true);
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        let findings = ByteContentValidator.validate(&view.package, None, ValidationCtx::default());
        assert_eq!(
            findings
                .iter()
                .map(|finding| finding.rule)
                .collect::<Vec<_>>(),
            ["signature-invalid"]
        );
    }

    #[test]
    fn build_keeps_a_symlinked_signed_payload_unjudged() {
        // A symlinked signed payload is never read — its blob is
        // link text, not the signed bytes — and verification
        // reports the signed file skipped instead of passing.
        use crate::validators::{ByteContentValidator, SourceValidator, ValidationCtx};
        let http = signed_payload_http(b"test", "120000", false);
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        assert_eq!(view.package.file_bytes("foo-2.0.tar.gz"), None);
        let skipped = ByteContentValidator.skipped(&view.package, None, ValidationCtx::default());
        assert!(
            skipped
                .iter()
                .any(|line| line.contains("no bytes for signed file foo-2.0.tar.gz")),
            "{skipped:?}"
        );
    }

    #[test]
    fn build_omits_an_oversized_signed_payload() {
        // A signed payload past the validator bound is not read
        // and does not fail the view — the local byte load omits
        // it the same way — and verification reports the signed
        // file skipped, never a silent pass.
        use crate::validators::{ByteContentValidator, SourceValidator, ValidationCtx};
        let oversized = crate::changelog::validate::MAX_VALIDATOR_FILE_BYTES as u64 + 1;
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json_sized(&[
                    ("foo.spec", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", 100),
                    (
                        "foo-2.0.tar.gz",
                        "dddddddddddddddddddddddddddddddddddddddd",
                        oversized,
                    ),
                    (
                        "foo-2.0.tar.gz.minisig",
                        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                        300,
                    ),
                    (
                        "foo.keyring",
                        "ffffffffffffffffffffffffffffffffffffffff",
                        100,
                    ),
                ]),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                ),
                &blob_bytes_json("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", MINISIG_SIG),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "ffffffffffffffffffffffffffffffffffffffff",
                ),
                &blob_bytes_json("ffffffffffffffffffffffffffffffffffffffff", MINISIG_KEY),
            );
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        assert_eq!(view.package.file_bytes("foo-2.0.tar.gz"), None);
        let skipped = ByteContentValidator.skipped(&view.package, None, ValidationCtx::default());
        assert!(
            skipped
                .iter()
                .any(|line| line.contains("no bytes for signed file foo-2.0.tar.gz")),
            "{skipped:?}"
        );
    }

    #[test]
    fn build_carries_a_signed_spec_payload() {
        // A signature over the spec itself: the spec's raw bytes
        // ride beside its decoded content, so verification
        // judges the exact signed bytes.
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                        (
                            "foo.spec.minisig",
                            "blob",
                            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                            "100644",
                        ),
                        (
                            "foo.keyring",
                            "blob",
                            "ffffffffffffffffffffffffffffffffffffffff",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "test"),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                ),
                &blob_bytes_json("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", MINISIG_SIG),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "ffffffffffffffffffffffffffffffffffffffff",
                ),
                &blob_bytes_json("ffffffffffffffffffffffffffffffffffffffff", MINISIG_KEY),
            );
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        assert_eq!(
            view.package.file_bytes("foo.spec"),
            Some(b"test".as_slice())
        );
    }

    #[test]
    fn build_omits_the_signed_payload_when_the_byte_budget_is_full() {
        // The retained-bytes budget is full of byte-judged files
        // (510 patches, the signature, the keyring): the signed
        // payload is omitted and verification reports it
        // skipped, instead of the view refusing over a file
        // only verification reads. The payload blob is not
        // stubbed, so reading it would fail the test.
        use crate::validators::{ByteContentValidator, SourceValidator, ValidationCtx};
        let patch = "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-old\n+new\n";
        let mut owned: Vec<(String, String, String, String)> = vec![
            (
                "foo.spec".to_string(),
                "blob".to_string(),
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
                "100644".to_string(),
            ),
            (
                "foo-2.0.tar.gz".to_string(),
                "blob".to_string(),
                "dddddddddddddddddddddddddddddddddddddddd".to_string(),
                "100644".to_string(),
            ),
            (
                "foo-2.0.tar.gz.minisig".to_string(),
                "blob".to_string(),
                "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string(),
                "100644".to_string(),
            ),
            (
                "foo.keyring".to_string(),
                "blob".to_string(),
                "ffffffffffffffffffffffffffffffffffffffff".to_string(),
                "100644".to_string(),
            ),
        ];
        for index in 0..510 {
            owned.push((
                format!("fix-{index}.patch"),
                "blob".to_string(),
                "1111111111111111111111111111111111111111".to_string(),
                "100644".to_string(),
            ));
        }
        let entries: Vec<(&str, &str, &str, &str)> = owned
            .iter()
            .map(|(path, entry_type, sha, mode)| {
                (
                    path.as_str(),
                    entry_type.as_str(),
                    sha.as_str(),
                    mode.as_str(),
                )
            })
            .collect();
        let http = FakeHttp::new()
            .with_get(&tree_url("openSUSE", "geectl"), &tree_json(&entries, false))
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "1111111111111111111111111111111111111111",
                ),
                &blob_json("1111111111111111111111111111111111111111", patch),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                ),
                &blob_bytes_json("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", MINISIG_SIG),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "ffffffffffffffffffffffffffffffffffffffff",
                ),
                &blob_bytes_json("ffffffffffffffffffffffffffffffffffffffff", MINISIG_KEY),
            );
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        assert_eq!(view.package.file_bytes("foo-2.0.tar.gz"), None);
        assert_eq!(
            view.package.file_bytes("fix-0.patch"),
            Some(patch.as_bytes())
        );
        let skipped = ByteContentValidator.skipped(&view.package, None, ValidationCtx::default());
        assert!(
            skipped
                .iter()
                .any(|line| line.contains("no bytes for signed file foo-2.0.tar.gz")),
            "{skipped:?}"
        );
    }

    #[test]
    fn build_omits_an_unreadable_signed_payload() {
        // A signed payload whose blob cannot be read is omitted,
        // not a refusal — verification reports the signed file
        // skipped, like the local byte load. The payload blob is
        // not stubbed, so its read fails.
        use crate::validators::{ByteContentValidator, SourceValidator, ValidationCtx};
        let http = signed_payload_http(b"test", "100644", false);
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        assert_eq!(view.package.file_bytes("foo-2.0.tar.gz"), None);
        let skipped = ByteContentValidator.skipped(&view.package, None, ValidationCtx::default());
        assert!(
            skipped
                .iter()
                .any(|line| line.contains("no bytes for signed file foo-2.0.tar.gz")),
            "{skipped:?}"
        );
    }

    #[test]
    fn fetch_without_bytes_leaves_the_signed_payload_unread() {
        // The base side carries no byte files at all: the signed
        // payload, signature, and keyring stay pending and
        // unread, so base bytes nobody judges cannot fail the
        // run.
        let http = signed_payload_http(b"test", "100644", true);
        let mut view =
            GiteaTreeView::build_listing(&client(&http), "openSUSE", "geectl", HEAD_SHA, None)
                .unwrap();
        view.fetch_blobs(&client(&http), "openSUSE", "geectl", false)
            .unwrap();
        assert_eq!(view.package.file_bytes("foo-2.0.tar.gz"), None);
        assert_eq!(view.pending_bytes.len(), 3);
        assert_eq!(http.get_calls().len(), 1, "the tree read only");
        assert_eq!(
            http.get_bytes_capped_calls().len(),
            1,
            "the spec blob, capped"
        );
    }

    #[test]
    fn fetch_without_bytes_leaves_byte_blobs_for_a_carrying_fetch() {
        // The base side fetches spec/changes only: the patch
        // blob stays unread and pending. A later carrying fetch
        // reads it and keeps the contents and md5s already
        // fetched, instead of rebuilding over them.
        let patch = "--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-old\n+new\n";
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                        (
                            "fix.patch",
                            "blob",
                            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                ),
                &blob_json("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", patch),
            );
        let mut view =
            GiteaTreeView::build_listing(&client(&http), "openSUSE", "geectl", HEAD_SHA, None)
                .unwrap();
        view.fetch_blobs(&client(&http), "openSUSE", "geectl", false)
            .unwrap();
        assert_eq!(view.package.file_bytes("fix.patch"), None);
        assert_eq!(view.pending_bytes.len(), 1);
        assert_eq!(http.get_calls().len(), 1, "the tree read only");
        assert_eq!(
            http.get_bytes_capped_calls().len(),
            1,
            "the spec blob, capped"
        );
        view.fetch_blobs(&client(&http), "openSUSE", "geectl", true)
            .unwrap();
        assert_eq!(view.package.file_bytes("fix.patch"), Some(patch.as_bytes()));
        assert_eq!(
            view.package
                .files()
                .iter()
                .find(|(name, _)| name == "foo.spec")
                .map(|(_, content)| content.as_str()),
            Some(SPEC)
        );
        assert!(view.committed.md5("foo.spec").unwrap().is_some());
        assert!(view.committed.md5("fix.patch").unwrap().is_some());
        // A further carrying fetch is a no-op.
        view.fetch_blobs(&client(&http), "openSUSE", "geectl", true)
            .unwrap();
        assert_eq!(http.get_calls().len(), 1, "the tree read only");
        assert_eq!(
            http.get_bytes_capped_calls().len(),
            2,
            "the spec and patch blobs, capped"
        );
    }

    #[test]
    fn build_roots_at_the_subdir() {
        // The walk: the commit tree lists the subdir directory,
        // the subdir tree lists the package files root-relative.
        // No recursive read runs: the `?recursive=1` URL is never
        // stubbed, so a recursive read would fail the test — and
        // the unrelated subtree is never read either.
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "Leap"),
                &tree_json(
                    &[
                        (
                            "000release-packages",
                            "tree",
                            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                            "040000",
                        ),
                        (
                            "other",
                            "tree",
                            "ffffffffffffffffffffffffffffffffffffffff",
                            "040000",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &tree_url_for(
                    "openSUSE",
                    "Leap",
                    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                ),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                        (
                            "foo-2.0.tar.gz",
                            "blob",
                            "dddddddddddddddddddddddddddddddddddddddd",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "Leap",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            );
        let view = build(
            &client(&http),
            "openSUSE",
            "Leap",
            HEAD_SHA,
            Some("000release-packages"),
            true,
        )
        .unwrap();
        assert_eq!(view.package.names(), vec!["foo-2.0.tar.gz", "foo.spec"]);
    }

    #[test]
    fn build_finds_a_subdir_child_on_the_second_page() {
        // The walk follows pagination: the subdir directory sits
        // on page two of the commit tree, past the first page of
        // siblings, and the walk still finds it instead of
        // reading the missing subdir as an empty view.
        let subdir_sha = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "Leap"),
                &tree_json(
                    &[(
                        "other",
                        "tree",
                        "ffffffffffffffffffffffffffffffffffffffff",
                        "040000",
                    )],
                    true,
                ),
            )
            .with_get(
                &format!("{}?page=2", tree_url("openSUSE", "Leap")),
                &tree_json(
                    &[("000release-packages", "tree", subdir_sha, "040000")],
                    false,
                ),
            )
            .with_get(
                &tree_url_for("openSUSE", "Leap", subdir_sha),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                        (
                            "foo-2.0.tar.gz",
                            "blob",
                            "dddddddddddddddddddddddddddddddddddddddd",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "Leap",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            );
        let view = build(
            &client(&http),
            "openSUSE",
            "Leap",
            HEAD_SHA,
            Some("000release-packages"),
            true,
        )
        .unwrap();
        assert_eq!(view.package.names(), vec!["foo-2.0.tar.gz", "foo.spec"]);
    }

    #[test]
    fn build_reads_a_package_directory_across_pages() {
        // The package directory read follows pagination: the
        // spec and changes files sit on page two, past the first
        // page of siblings, and the view still carries their
        // contents.
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[(
                        "foo-2.0.tar.gz",
                        "blob",
                        "dddddddddddddddddddddddddddddddddddddddd",
                        "100644",
                    )],
                    true,
                ),
            )
            .with_get(
                &format!("{}?page=2", tree_url("openSUSE", "geectl")),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                        (
                            "foo.changes",
                            "blob",
                            "cccccccccccccccccccccccccccccccccccccccc",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "cccccccccccccccccccccccccccccccccccccccc",
                ),
                &blob_json("cccccccccccccccccccccccccccccccccccccccc", CHANGES),
            );
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        assert_eq!(
            view.package.names(),
            vec!["foo-2.0.tar.gz", "foo.changes", "foo.spec"]
        );
    }

    #[test]
    fn build_refuses_a_truncated_listing() {
        // Ten truncated pages: the read stops at the page bound
        // with the listing still cut, and the view refuses it
        // instead of reading a partial view as complete.
        let mut http = FakeHttp::new();
        for page in 1..=10u32 {
            let url = if page == 1 {
                tree_url("openSUSE", "geectl")
            } else {
                format!("{}?page={page}", tree_url("openSUSE", "geectl"))
            };
            http = http.with_get(&url, &tree_json(&[], true));
        }
        let err = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("truncated"), "{err}");
    }

    #[test]
    fn build_returns_an_empty_view_for_a_missing_subdir() {
        // The commit tree names no such directory: the walk ends
        // with no root tree, and the empty view lets the caller
        // classify the side — a PR that adds the directory
        // validates against no base, one that removes it reaches
        // the no-spec skip.
        let http = FakeHttp::new().with_get(
            &tree_url("openSUSE", "Leap"),
            &tree_json(
                &[(
                    "other",
                    "tree",
                    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                    "040000",
                )],
                false,
            ),
        );
        let view = build(
            &client(&http),
            "openSUSE",
            "Leap",
            HEAD_SHA,
            Some("000release-packages"),
            true,
        )
        .unwrap();
        assert!(view.package.names().is_empty());
        assert!(!view.has_spec());
    }

    #[test]
    fn build_refuses_a_truncated_subdir_listing() {
        // The subdir listing stays cut through ten pages: the
        // read stops at the page bound and the view refuses it.
        let mut http = FakeHttp::new().with_get(
            &tree_url("openSUSE", "Leap"),
            &tree_json(
                &[(
                    "000release-packages",
                    "tree",
                    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                    "040000",
                )],
                false,
            ),
        );
        for page in 1..=10u32 {
            let url = if page == 1 {
                tree_url_for(
                    "openSUSE",
                    "Leap",
                    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                )
            } else {
                format!(
                    "{}?page={page}",
                    tree_url_for(
                        "openSUSE",
                        "Leap",
                        "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                    )
                )
            };
            http = http.with_get(&url, &tree_json(&[], true));
        }
        let err = build(
            &client(&http),
            "openSUSE",
            "Leap",
            HEAD_SHA,
            Some("000release-packages"),
            true,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("truncated"), "{err}");
    }

    #[test]
    fn build_ignores_nested_files_and_directories() {
        // A non-recursive listing carries no nested paths; the
        // directory and submodule entries are skipped like
        // directories.
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                        (
                            "tests",
                            "tree",
                            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                            "040000",
                        ),
                        (
                            "vendor",
                            "commit",
                            "1111111111111111111111111111111111111111",
                            "160000",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            );
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        // The submodule is excluded, like a directory.
        assert_eq!(view.package.names(), vec!["foo.spec"]);
    }

    #[test]
    fn build_leaves_a_symlinked_spec_unread() {
        // A symlink's blob is its link text: the spec is named in
        // the view but carries no content, so the caller skips
        // rather than validating the target path as a spec. No
        // blob read is stubbed for the symlink, so a read of it
        // would fail the test.
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "120000",
                        ),
                        (
                            "foo.changes",
                            "blob",
                            "cccccccccccccccccccccccccccccccccccccccc",
                            "100644",
                        ),
                        (
                            "foo-2.0.tar.gz",
                            "blob",
                            "dddddddddddddddddddddddddddddddddddddddd",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "cccccccccccccccccccccccccccccccccccccccc",
                ),
                &blob_json("cccccccccccccccccccccccccccccccccccccccc", CHANGES),
            );
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        assert_eq!(view.package.names(), vec!["foo-2.0.tar.gz", "foo.changes"]);
        assert!(!view.has_spec());
        assert_eq!(view.symlink_content(), vec!["foo.spec".to_string()]);
        assert!(view.committed.contains("foo.spec"));
        assert_eq!(view.committed.md5("foo.spec").unwrap(), None);
    }

    #[test]
    fn build_decodes_a_legacy_encoded_changes_file() {
        // A Latin-1 changes file decodes like the filing path
        // reads it, instead of refusing on non-UTF-8 bytes: the
        // `ü` rides as one raw byte in the blob.
        let mut changes = CHANGES.as_bytes().to_vec();
        changes.extend_from_slice(b"- J\xfcrgen update\n");
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                        (
                            "foo.changes",
                            "blob",
                            "cccccccccccccccccccccccccccccccccccccccc",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "cccccccccccccccccccccccccccccccccccccccc",
                ),
                &blob_bytes_json("cccccccccccccccccccccccccccccccccccccccc", &changes),
            );
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        let content = view
            .package
            .files()
            .iter()
            .find(|(name, _)| name == "foo.changes")
            .map(|(_, content)| content.as_str())
            .unwrap();
        assert!(content.contains("Jürgen update"), "{content}");
    }

    #[test]
    fn committed_md5_comes_from_the_original_blob_bytes() {
        // A legacy-encoded changes file decodes to different
        // bytes than the blob carries: the committed md5 is the
        // digest of the original blob bytes, so decoding never
        // changes it — the source-URL scan compares it against
        // the md5 of a downloaded file. The decoded text still
        // rides in the effective package alone.
        let mut changes = CHANGES.as_bytes().to_vec();
        changes.extend_from_slice(b"- J\xfcrgen update\n");
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                        (
                            "foo.changes",
                            "blob",
                            "cccccccccccccccccccccccccccccccccccccccc",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "cccccccccccccccccccccccccccccccccccccccc",
                ),
                &blob_bytes_json("cccccccccccccccccccccccccccccccccccccccc", &changes),
            );
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        let decoded = view
            .package
            .files()
            .iter()
            .find(|(name, _)| name == "foo.changes")
            .map(|(_, content)| content.clone())
            .unwrap();
        assert!(decoded.contains("Jürgen update"), "{decoded}");
        assert_ne!(decoded.as_bytes(), changes.as_slice());
        assert_eq!(
            view.committed.md5("foo.changes").unwrap(),
            Some(format!("{:x}", md5::compute(&changes)))
        );
        assert_ne!(
            view.committed.md5("foo.changes").unwrap(),
            Some(format!("{:x}", md5::compute(decoded.as_bytes())))
        );
    }

    #[test]
    fn build_skips_blob_fetch_for_a_linked_tree() {
        // A linked head skips: the spec blob is never read — its
        // read is stubbed to fail, so a fetch of it would fail
        // the test instead of skipping the run.
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "_link",
                            "blob",
                            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                            "100644",
                        ),
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get_error(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                ErrorKind::ServerError,
            );
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        assert!(view.has_link());
        assert_eq!(view.package.names(), vec!["_link", "foo.spec"]);
        assert_eq!(
            view.package
                .files()
                .iter()
                .find(|(name, _)| name == "foo.spec")
                .map(|(_, content)| content.as_str()),
            Some("")
        );
        assert_eq!(view.committed.md5("foo.spec").unwrap(), None);
    }

    #[test]
    fn build_skips_blob_fetch_for_a_head_with_no_spec() {
        // A head with no spec skips: the changes blob is never
        // read — its read is stubbed to fail, so a fetch of it
        // would fail the test instead of skipping the run.
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "foo.changes",
                            "blob",
                            "cccccccccccccccccccccccccccccccccccccccc",
                            "100644",
                        ),
                        (
                            "foo-2.0.tar.gz",
                            "blob",
                            "dddddddddddddddddddddddddddddddddddddddd",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get_error(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "cccccccccccccccccccccccccccccccccccccccc",
                ),
                ErrorKind::ServerError,
            );
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap();
        assert!(!view.has_spec());
        assert_eq!(view.package.names(), vec!["foo-2.0.tar.gz", "foo.changes"]);
        assert_eq!(view.committed.md5("foo.changes").unwrap(), None);
    }

    #[test]
    fn build_fetches_changes_blob_for_a_base_with_no_spec() {
        // A base with no spec is comparison input, not a skip:
        // its changes blob is fetched even though the head side
        // would skip the same listing — otherwise the registry
        // would compare against an empty changelog.
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "foo.changes",
                            "blob",
                            "cccccccccccccccccccccccccccccccccccccccc",
                            "100644",
                        ),
                        (
                            "foo-2.0.tar.gz",
                            "blob",
                            "dddddddddddddddddddddddddddddddddddddddd",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "cccccccccccccccccccccccccccccccccccccccc",
                ),
                &blob_json("cccccccccccccccccccccccccccccccccccccccc", CHANGES),
            );
        let view = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, false).unwrap();
        assert!(!view.has_spec());
        assert_eq!(
            view.package
                .files()
                .iter()
                .find(|(name, _)| name == "foo.changes")
                .map(|(_, content)| content.as_str()),
            Some(CHANGES)
        );
        assert!(view.committed.md5("foo.changes").unwrap().is_some());
    }

    #[test]
    fn build_listing_reads_no_blob() {
        // The listing view classifies without reading a blob: the
        // spec blob is stubbed to fail, so a read of it would fail
        // the test — the caller fetches blobs only after both
        // sides are classified as proceeding.
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                        (
                            "foo.changes",
                            "blob",
                            "cccccccccccccccccccccccccccccccccccccccc",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get_error(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                ErrorKind::ServerError,
            );
        let view =
            GiteaTreeView::build_listing(&client(&http), "openSUSE", "geectl", HEAD_SHA, None)
                .unwrap();
        assert!(view.has_spec());
        assert_eq!(
            view.package
                .files()
                .iter()
                .find(|(name, _)| name == "foo.spec")
                .map(|(_, content)| content.as_str()),
            Some("")
        );
    }

    #[test]
    fn fetch_blobs_fills_a_listing() {
        // The listing carries names only; fetching fills the
        // spec/changes contents and the committed md5s, so the
        // view the registry reads is the full one.
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                        (
                            "foo.changes",
                            "blob",
                            "cccccccccccccccccccccccccccccccccccccccc",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "cccccccccccccccccccccccccccccccccccccccc",
                ),
                &blob_json("cccccccccccccccccccccccccccccccccccccccc", CHANGES),
            );
        let mut view =
            GiteaTreeView::build_listing(&client(&http), "openSUSE", "geectl", HEAD_SHA, None)
                .unwrap();
        assert_eq!(
            view.package
                .files()
                .iter()
                .find(|(name, _)| name == "foo.spec")
                .map(|(_, content)| content.as_str()),
            Some("")
        );
        view.fetch_blobs(&client(&http), "openSUSE", "geectl", true)
            .unwrap();
        assert_eq!(
            view.package
                .files()
                .iter()
                .find(|(name, _)| name == "foo.spec")
                .map(|(_, content)| content.as_str()),
            Some(SPEC)
        );
        assert!(view.committed.md5("foo.spec").unwrap().is_some());
    }

    #[test]
    fn fetch_blobs_refuses_a_view_with_too_many_blobs() {
        // 65 spec files at the package root: past the blob-read
        // limit, so the fetch refuses before reading any blob —
        // the tree read is the only GET the run makes.
        let owned: Vec<(String, String, String, String)> = (0..65)
            .map(|i| {
                (
                    format!("spec{i:02}.spec"),
                    "blob".to_string(),
                    format!("{i:040x}"),
                    "100644".to_string(),
                )
            })
            .collect();
        let entries: Vec<(&str, &str, &str, &str)> = owned
            .iter()
            .map(|(path, entry_type, sha, mode)| {
                (
                    path.as_str(),
                    entry_type.as_str(),
                    sha.as_str(),
                    mode.as_str(),
                )
            })
            .collect();
        let http =
            FakeHttp::new().with_get(&tree_url("openSUSE", "geectl"), &tree_json(&entries, false));
        let err = build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("64-blob read limit"), "{err}");
        assert_eq!(http.get_calls().len(), 1, "no blob read runs");
    }

    #[test]
    fn fetch_blobs_keeps_pending_after_a_failed_fetch() {
        // A blob read that fails must not drain the pending
        // list: the second call on the same view retries the
        // fetch instead of returning success over an unfetched
        // view. A third call after the successful retry is a
        // no-op, so the view is never rebuilt over fetched
        // contents.
        let blob_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(&[("foo.spec", "blob", blob_sha, "100644")], false),
            )
            .with_get(
                &blob_url("openSUSE", "geectl", blob_sha),
                &blob_json(blob_sha, SPEC),
            )
            .with_get_error_sequence(
                &blob_url("openSUSE", "geectl", blob_sha),
                &[ErrorKind::ServerError],
            );
        let mut view =
            GiteaTreeView::build_listing(&client(&http), "openSUSE", "geectl", HEAD_SHA, None)
                .unwrap();
        let err = view
            .fetch_blobs(&client(&http), "openSUSE", "geectl", true)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(
            view.package
                .files()
                .iter()
                .find(|(name, _)| name == "foo.spec")
                .map(|(_, content)| content.as_str()),
            Some("")
        );
        view.fetch_blobs(&client(&http), "openSUSE", "geectl", true)
            .unwrap();
        assert_eq!(
            view.package
                .files()
                .iter()
                .find(|(name, _)| name == "foo.spec")
                .map(|(_, content)| content.as_str()),
            Some(SPEC)
        );
        assert!(view.committed.md5("foo.spec").unwrap().is_some());
        view.fetch_blobs(&client(&http), "openSUSE", "geectl", true)
            .unwrap();
        assert_eq!(
            view.package
                .files()
                .iter()
                .find(|(name, _)| name == "foo.spec")
                .map(|(_, content)| content.as_str()),
            Some(SPEC)
        );
        // The third call makes no further read: the fetch ran
        // once, and the view is never rebuilt over fetched
        // contents. The blob reads are the capped shape, so
        // they record apart from the tree's plain GET.
        assert_eq!(http.get_calls().len(), 1, "the tree read only");
        assert_eq!(http.get_bytes_capped_calls().len(), 2, "2 blob reads");
    }

    #[test]
    fn fetch_blobs_keeps_pending_after_a_budget_refusal() {
        // A blob that would push the view past the content
        // budget refuses instead of accumulating — and the
        // pending list stays intact, so a second call re-attempts
        // the fetch instead of returning success over an
        // unfetched view.
        let blob_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let big = vec![b'x'; MAX_TREE_CONTENT_BYTES + 1];
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(&[("foo.spec", "blob", blob_sha, "100644")], false),
            )
            .with_get(
                &blob_url("openSUSE", "geectl", blob_sha),
                &blob_bytes_json(blob_sha, &big),
            );
        let mut view =
            GiteaTreeView::build_listing(&client(&http), "openSUSE", "geectl", HEAD_SHA, None)
                .unwrap();
        let err = view
            .fetch_blobs(&client(&http), "openSUSE", "geectl", true)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("past the 10485760-byte budget"),
            "{err}"
        );
        assert_eq!(view.pending.len(), 1);
        // The retry refuses again: the pending list is intact,
        // so the second call re-attempts the fetch instead of
        // returning success.
        let err = view
            .fetch_blobs(&client(&http), "openSUSE", "geectl", true)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert_eq!(view.pending.len(), 1);
        assert_eq!(
            view.package
                .files()
                .iter()
                .find(|(name, _)| name == "foo.spec")
                .map(|(_, content)| content.as_str()),
            Some("")
        );
        assert_eq!(http.get_calls().len(), 1, "the tree read only");
        // Both attempts read the blob capped at the whole
        // remaining budget: the transport cap derived from
        // 10 MiB decoded (base64 form plus envelope allowance)
        // is what the fake records, and the refusal is the
        // budget's, at read time.
        let transport_cap = MAX_TREE_CONTENT_BYTES.div_ceil(3) * 4 + 4096;
        assert_eq!(
            http.get_bytes_capped_calls(),
            vec![
                (
                    blob_url("openSUSE", "geectl", blob_sha),
                    transport_cap,
                    true
                ),
                (
                    blob_url("openSUSE", "geectl", blob_sha),
                    transport_cap,
                    true
                ),
            ]
        );
    }

    #[test]
    fn fetch_blobs_caps_each_blob_at_the_remaining_budget() {
        // Each blob read is capped at the budget the blobs
        // before it left: the second read's cap is the whole
        // budget minus the first blob's charged text, so the
        // combined download is bounded during the reads, not
        // charged after them.
        let http = FakeHttp::new()
            .with_get(
                &tree_url("openSUSE", "geectl"),
                &tree_json(
                    &[
                        (
                            "foo.spec",
                            "blob",
                            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                            "100644",
                        ),
                        (
                            "foo.changes",
                            "blob",
                            "cccccccccccccccccccccccccccccccccccccccc",
                            "100644",
                        ),
                    ],
                    false,
                ),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                &blob_json("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SPEC),
            )
            .with_get(
                &blob_url(
                    "openSUSE",
                    "geectl",
                    "cccccccccccccccccccccccccccccccccccccccc",
                ),
                &blob_json("cccccccccccccccccccccccccccccccccccccccc", CHANGES),
            );
        let mut view =
            GiteaTreeView::build_listing(&client(&http), "openSUSE", "geectl", HEAD_SHA, None)
                .unwrap();
        view.fetch_blobs(&client(&http), "openSUSE", "geectl", true)
            .unwrap();
        let transport_cap = |decoded: usize| decoded.div_ceil(3) * 4 + 4096;
        assert_eq!(
            http.get_bytes_capped_calls(),
            vec![
                (
                    blob_url(
                        "openSUSE",
                        "geectl",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    ),
                    transport_cap(MAX_TREE_CONTENT_BYTES),
                    true,
                ),
                (
                    blob_url(
                        "openSUSE",
                        "geectl",
                        "cccccccccccccccccccccccccccccccccccccccc"
                    ),
                    transport_cap(MAX_TREE_CONTENT_BYTES - SPEC.len()),
                    true,
                ),
            ]
        );
    }

    #[test]
    fn fetch_blobs_keeps_pending_after_a_count_refusal() {
        // 65 spec files at the package root: past the blob-read
        // limit, so the fetch refuses before reading any blob —
        // and the pending list stays intact, so a retry refuses
        // again instead of returning success over an unfetched
        // view.
        let owned: Vec<(String, String, String, String)> = (0..65)
            .map(|i| {
                (
                    format!("spec{i:02}.spec"),
                    "blob".to_string(),
                    format!("{i:040x}"),
                    "100644".to_string(),
                )
            })
            .collect();
        let entries: Vec<(&str, &str, &str, &str)> = owned
            .iter()
            .map(|(path, entry_type, sha, mode)| {
                (
                    path.as_str(),
                    entry_type.as_str(),
                    sha.as_str(),
                    mode.as_str(),
                )
            })
            .collect();
        let http =
            FakeHttp::new().with_get(&tree_url("openSUSE", "geectl"), &tree_json(&entries, false));
        let mut view =
            GiteaTreeView::build_listing(&client(&http), "openSUSE", "geectl", HEAD_SHA, None)
                .unwrap();
        assert_eq!(view.pending.len(), 65);
        let err = view
            .fetch_blobs(&client(&http), "openSUSE", "geectl", true)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("64-blob read limit"), "{err}");
        assert_eq!(view.pending.len(), 65);
        assert_eq!(http.get_calls().len(), 1, "no blob read runs");
    }

    #[test]
    fn content_budget_refuses_past_the_budget() {
        let mut budget = RetainedByteBudget::new(usize::MAX, MAX_TREE_CONTENT_BYTES);
        budget.charge("a.spec", MAX_TREE_CONTENT_BYTES - 1).unwrap();
        let err = budget.charge("b.spec", 2).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("past the 10485760-byte budget"),
            "{err}"
        );
        // Exactly at the budget still charges: the refusal is
        // past the budget, not at it.
        budget.charge("b.spec", 1).unwrap();
        let err = budget.charge("c.spec", 1).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn content_budget_diagnostic_escapes_the_filename() {
        // A filename carrying a line break must not inject a
        // second line into the diagnostic.
        let mut budget = RetainedByteBudget::new(usize::MAX, MAX_TREE_CONTENT_BYTES);
        let err = budget
            .charge("a\nb.spec", MAX_TREE_CONTENT_BYTES + 1)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(!err.to_string().contains('\n'), "{err}");
        assert!(err.to_string().contains("a\\nb.spec"), "{err}");
    }
}
