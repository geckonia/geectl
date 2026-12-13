//! Git-tree views for the source-vs-base validator registry: the
//! effective package of a Gitea pull request's head and base trees,
//! so the registry runs over the pull request's own files instead
//! of the OBS package synced from the base branch.
//!
//! A view is the package root's files: `.spec`/`.changes`
//! contents ride, every other file is name-only — exactly the
//! [`EffectivePackage`] shape the filing check and the precommit
//! gate build from their own reads. The tree read is one
//! non-recursive `repo_tree` of the package root per side — the
//! commit tree, or the scmsync `?subdir=` walked down — plus one
//! `repo_blob` per spec/changes file, read by blob ID; a truncated
//! listing refuses, never a partial view. A `_link` at the package
//! root skips the check: a link expands only through an OBS read,
//! and the sync path still covers it post-merge. A root with no
//! `.spec` skips the check too: the package is not at that root,
//! and a verdict over the wrong files would be worse than no verdict.

use crate::error::{ErrorKind, GeectlError};
use crate::gitea::GiteaClient;
use crate::text::{decode_legacy_text, has_suffix_ci};
use crate::validators::{CommittedFiles, EffectivePackage};
use std::collections::{HashMap, HashSet};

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
}

/// Whether a package-root file carries content in the view: the
/// `.spec`/`.changes` files, matched case-insensitively, like the
/// effective package itself.
fn carries_content(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".spec") || lower.ends_with(".changes")
}

impl GiteaTreeView {
    /// Build the view over one commit SHA: the package root's own
    /// tree — the commit tree, or the scmsync `?subdir=` walked
    /// down one level at a time — with the spec/changes contents
    /// read by blob ID. A truncated listing refuses; a subdir
    /// with no files in the tree returns the empty view, and the
    /// caller classifies it: a PR that adds the package directory
    /// validates against no base, one that removes it reaches the
    /// no-spec skip.
    pub(crate) fn build(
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
                    fetched: HashMap::new(),
                },
                symlink_content: Vec::new(),
            });
        };
        let tree = gitea.repo_tree(owner, repo, &root_sha, false)?;
        if tree.truncated {
            return Err(truncated_listing(owner, repo, sha));
        }
        let mut files: Vec<(String, String)> = Vec::new();
        let mut fetched: HashMap<String, String> = HashMap::new();
        let mut names: HashSet<String> = HashSet::new();
        let mut symlink_content: Vec<String> = Vec::new();
        for entry in &tree.entries {
            // A directory entry carries no file: its files arrive
            // as separate entries. A submodule is not a file
            // either: its name in the view would read as an
            // unreferenced source file, so it is excluded like
            // directories.
            if entry.entry_type == "tree" || entry.entry_type == "commit" {
                continue;
            }
            // The listing is the package root's own tree, so every
            // entry is already root-relative; a nested path is not
            // a package file, like an OBS listing, so a `tests/`
            // directory never reads as an unreferenced source
            // file — the guard stays for a server that lists
            // deeper than asked.
            let relative = entry.path.as_str();
            if relative.contains('/') {
                continue;
            }
            names.insert(relative.to_string());
            if entry.entry_type == "blob" && carries_content(relative) {
                if entry.mode == "120000" {
                    // A symlink's blob is its link text, not the
                    // file's content: validating it as a spec or
                    // changelog would judge the target path. The
                    // name stays in the view; the content stays
                    // unread, and the caller skips the run rather
                    // than judging without it.
                    symlink_content.push(relative.to_string());
                    continue;
                }
                let bytes = gitea.repo_blob(owner, repo, &entry.sha)?;
                let content = decode_tree_text(relative, &bytes)?;
                fetched.insert(relative.to_string(), content.clone());
                files.push((relative.to_string(), content));
            } else {
                files.push((relative.to_string(), String::new()));
            }
        }
        Ok(GiteaTreeView {
            package: EffectivePackage::new(files),
            committed: TreeCommitted { names, fetched },
            symlink_content,
        })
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
        let tree = gitea.repo_tree(owner, repo, &current, false)?;
        if tree.truncated {
            return Err(truncated_listing(owner, repo, sha));
        }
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

/// A truncated tree listing refuses: a partial listing must never
/// read as a complete view.
fn truncated_listing(owner: &str, repo: &str, sha: &str) -> GeectlError {
    GeectlError::new(
        ErrorKind::ServerError,
        format!(
            "refusing to validate {owner}/{repo}@{sha}: the tree listing is truncated; a partial listing must never read as a complete view"
        ),
    )
}

/// Decode a pinned blob's bytes like `ObsClient::cat_text`
/// decodes a package file: a `.changes` file transcodes legacy
/// bytes, a `.spec` file reads lossy, any other file stays strict
/// — the tree read accepts what the filing path accepts. Only
/// spec/changes contents are ever fetched, so the strict arm is
/// unreachable in practice; it refuses rather than guessing, like
/// the filing read.
fn decode_tree_text(name: &str, bytes: &[u8]) -> Result<String, GeectlError> {
    if has_suffix_ci(name, ".changes") {
        Ok(decode_legacy_text(bytes))
    } else if has_suffix_ci(name, ".spec") {
        Ok(String::from_utf8_lossy(bytes).into_owned())
    } else {
        String::from_utf8(bytes.to_vec()).map_err(|err| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!("{name:?} is not valid UTF-8: {err}"),
            )
        })
    }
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
    fetched: HashMap<String, String>,
}

impl CommittedFiles for TreeCommitted {
    fn md5(&self, name: &str) -> Result<Option<String>, GeectlError> {
        Ok(self
            .fetched
            .get(name)
            .map(|content| format!("{:x}", md5::compute(content.as_bytes()))))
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

    /// A Gitea client over canned responses, like the `gitea` tests'
    /// own client: the configured instance, bearer token.
    fn client(http: &dyn crate::http::HttpClient) -> GiteaClient<'_> {
        GiteaClient::new(
            http,
            Credentials::Bearer {
                token: "test-token".to_string(),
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
        let view =
            GiteaTreeView::build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None).unwrap();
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
        let view = GiteaTreeView::build(
            &client(&http),
            "openSUSE",
            "Leap",
            HEAD_SHA,
            Some("000release-packages"),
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
        let view = GiteaTreeView::build(
            &client(&http),
            "openSUSE",
            "Leap",
            HEAD_SHA,
            Some("000release-packages"),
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
        let view =
            GiteaTreeView::build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None).unwrap();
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
        let err =
            GiteaTreeView::build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None).unwrap_err();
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
        let view = GiteaTreeView::build(
            &client(&http),
            "openSUSE",
            "Leap",
            HEAD_SHA,
            Some("000release-packages"),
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
        let err = GiteaTreeView::build(
            &client(&http),
            "openSUSE",
            "Leap",
            HEAD_SHA,
            Some("000release-packages"),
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
        let view =
            GiteaTreeView::build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None).unwrap();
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
        let view =
            GiteaTreeView::build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None).unwrap();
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
        let view =
            GiteaTreeView::build(&client(&http), "openSUSE", "geectl", HEAD_SHA, None).unwrap();
        let content = view
            .package
            .files()
            .iter()
            .find(|(name, _)| name == "foo.changes")
            .map(|(_, content)| content.as_str())
            .unwrap();
        assert!(content.contains("Jürgen update"), "{content}");
    }
}
