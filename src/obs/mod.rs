//! OBS operations: the devel-project lookup, the open-submit-request
//! check, and submit-request filing.
//!
//! This is the library surface a tool uses to move a package update
//! through the distribution. An agent (for example freshcrab) drives
//! it like this: resolve the package's devel project, read the devel
//! version, check no open submit request already targets the package,
//! build a validated submit-request payload, and file it — or, in
//! dry-run, log exactly what would be filed and file nothing.
//!
//! The `pub use` re-exports below are that public surface: callers use
//! `crate::obs::X`, never a leaf module. The re-exports stay — they are
//! the promised API, not indirection to remove.
//!
//! Behaviour rules, from the openSUSE packaging guide
//! (`references/osc-usage.md` "Requests" and "Lookup",
//! `references/request-text.md` "SR and PR messages",
//! `references/git-workflow.md` "Submitting changes", and
//! `references/changelog-rules.md"):
//! - A submit request targets the DEVEL project, or Factory from
//!   the recorded devel project and package: a Factory target is
//!   verified live at filing against the target package meta.
//! - A scmsync-fed target is refused at filing: the target project
//!   meta carries `<scmsync>`, so the project syncs from git and
//!   takes no submit requests.
//! - Filing supersedes the open submit requests for the payload's
//!   hop — the same source and target — from the authenticated
//!   user. [`SrFiling::file`] files the new request first, then
//!   supersedes each open one for that hop with it; the supersede
//!   is unconditional within the hop. [`SrFiling::refile`]
//!   supersedes the named old request plus the other open ones for
//!   the hop, and refuses when the named request is for another
//!   hop. The open-request check is also available on its own as
//!   [`ObsClient::has_open_sr`].
//! - The SR description follows the guide's message format: one
//!   headline (at most 160 characters), then `- ` lines for
//!   staging, needs, and rebuilds. The library validates the
//!   description lengths (see [`SrPayload`]).
//! - A security fix's `.changes` entry must name every CVE it fixes.
//!   When
//!   the caller supplies CVE ids, [`SrPayload::new`] refuses a
//!   `.changes` entry that does not name each of them.
//! - A failed lookup must never read as good news: a lookup that
//!   errors (transport, auth, unexpected response) returns an error,
//!   never a silent "not found" or "no open SR". Only a successful
//!   response that carries no result reads as "none" / "false".
//! - The full submit-request lifecycle is file -> supersede -> delete
//!   branch, and the branch dies by default: every payload from a home
//!   source carries `opt_sourceupdate="cleanup"`, so OBS deletes the
//!   source branch
//!   when the request is accepted (and the source project with it,
//!   when that was its last package and it is not a top-level home
//!   project). A superseded request always points at a real
//!   replacement: [`SrFiling::refile`] files the new request first and
//!   only then supersedes the old one with it. The old branch still
//!   needs an explicit delete — a superseded request never reaches
//!   accept, so the server-side cleanup never runs for it — and so
//!   does any branch whose request was filed without the attribute or
//!   was declined. Deleting a branch refuses while requests in `new`,
//!   `review`, or `declined` state involve the package as a submit
//!   source or target, because the API would silently revoke/decline
//!   them; the caller resolves those requests first, or forces the
//!   delete explicitly (see [`ObsClient::delete_package`]).
//! - The supersede and delete semantics are validated against the OBS
//!   API server code, not copied from osc. osc's flow is a reference
//!   to check against, not ground truth: where osc and the API
//!   disagree, the API wins and the discrepancy is documented on the
//!   method. Concretely: `superseded_by` is required by the server
//!   (a supersede without it is refused); superseding is allowed from
//!   `new`, `review`, and `declined` but refused from any final state
//!   (`accepted`, `superseded`, `revoked`); the server does not verify
//!   that `superseded_by` names a real request, so the file-first
//!   ordering is what makes the link real; and a package delete does
//!   not fail on open requests — it revokes them as source and
//!   declines them as target — which is why the library refuses the
//!   delete instead of letting the API close them silently.
//! - The source-update attribute is validated against the OBS API
//!   server code, not copied from osc: the only values the server
//!   accepts are `update`, `noupdate`, and `cleanup`
//!   (`BsRequestAction::VALID_SOURCEUPDATE_OPTIONS`); the library
//!   emits `cleanup` by default for a home source, refuses cleanup
//!   for any other source, and refuses any other value. On
//!   accept the server deletes the source package
//!   (`BsRequestActionSubmit` calls `source_cleanup`), and the source
//!   project with it when it was its last package — except a
//!   top-level `home:<user>` project, which is never deleted. The
//!   server also defaults to cleanup itself when no value is given
//!   and the source is the filer's branch project for the target, but
//!   the library sends the value explicitly: the server default only
//!   covers branch projects, and pr-guard refuses a `home:`
//!   subproject filing without it. Cleanup is refused at creation
//!   when the source project is not local, or when the source package
//!   is used as a devel package by other packages; and the filer must
//!   be able to modify the source. A forward from a devel project
//!   uses [`SrPayload::without_cleanup`]: accept with cleanup would
//!   delete the devel package.
//!
//! Credentials come from geectl's auth surface (`EnvObsAuth`, OBS
//! Basic via `GEECTL_OBS_USERNAME` + `GEECTL_OBS_PASSWORD` or
//! `GEECTL_OBS_PASSWORD_FILE`). The public reads need no credentials
//! (see Credentials in `docs/architecture.md`). The open-SR search and
//! the filing POST need them and fail loudly without them. No credential
//! is stored here, and no request carries one over cleartext http
//! except to a loopback host (the transport guard in `http.rs`).
//!
//! The OBS API base is `https://api.opensuse.org` by default. A
//! custom base is accepted for a test instance (see
//! [`ObsClient::with_base`]): it must be `https://` with a host, or
//! `http://` on a loopback host. URLs are built with the encoders
//! from `url.rs` (one encoder per context); the base itself is
//! carried as a string because the URL builder rightly rejects
//! `http://` bases, and the test instance is plain http on loopback
//! (the same reason the live harness builds its URLs as strings).
//!
//! The live executor that actually branches, bumps, cleans, builds,
//! and runs the package gates is NOT part of this module: the library
//! files, supersedes, and deletes; the caller owns the package work.
//! Branch deletion stays a separate explicit call — the caller decides
//! when a branch is safe to delete — but the full sequence (file ->
//! supersede -> delete branch) is documented on [`SrFiling::refile`].

pub(crate) mod branch;
pub(crate) mod build;
pub(crate) mod build_summary;
pub(crate) mod client;
pub(crate) mod common;
pub(crate) mod devel_packages;
pub(crate) mod forward_check;
pub(crate) mod maintenance;
pub(crate) mod meta;
pub(crate) mod payload;
pub(crate) mod prjconf;
pub(crate) mod remote;
pub(crate) mod request;
pub(crate) mod services;
pub(crate) mod staging;
#[cfg(test)]
pub(crate) mod test_support;
pub(crate) mod types;

pub(crate) use self::branch::build_link_meta;
pub(crate) use self::build::has_url_scheme;
pub use self::build::package_show_url;
pub use self::build::parse_build_log_url;
pub(crate) use self::build::repository_element;
pub use self::build::results_across_instances;
pub(crate) use self::build::validate_repository_settings;
pub use self::build::AddRepositoryOutcome;
pub use self::build::BinaryFile;
pub use self::build::BuildDep;
pub use self::build::BuildHistoryEntry;
pub use self::build::BuildInfo;
pub use self::build::BuildLogCoordinates;
pub use self::build::BuildLogQuery;
pub use self::build::BuildResult;
pub use self::build::BuildResults;
pub use self::build::BuildVerdict;
pub use self::build::ExtDependency;
pub use self::build::FileInfo;
pub use self::build::InstanceBuildResults;
pub use self::build::JobHistoryEntry;
pub use self::build::JobStatus;
pub use self::build::PackageBuildStatus;
pub use self::build::PackageDeps;
pub use self::build::PreExistingCell;
pub use self::build::PreinstallImage;
pub use self::build::ProvidedBy;
pub use self::build::ResultsQuery;
pub use self::build::VerdictOutcome;
pub use self::build::VerdictScope;
pub use self::build_summary::summarize_build_log;
pub use self::build_summary::BuildLogSummary;
pub use self::build_summary::BuildLogVerdict;
pub use self::build_summary::UserGroupCheck;
pub use self::client::ObsClient;
pub(crate) use self::common::action_tag_type;
pub(crate) use self::common::element_text;
pub(crate) use self::common::elements;
pub(crate) use self::common::filter_history;
pub(crate) use self::common::find_element_tag;
pub(crate) use self::common::meta_envelope;
pub(crate) use self::common::meta_roles;
pub(crate) use self::common::parse_created_request;
pub use self::common::parse_project_package;
pub(crate) use self::common::parse_request_ids;
pub(crate) use self::common::parse_request_ids_for_action;
pub(crate) use self::common::parse_request_ids_with_creators;
pub(crate) use self::common::parse_request_ids_with_targets;
pub(crate) use self::common::parse_search_matches;
pub(crate) use self::common::parse_status_code;
pub(crate) use self::common::parse_status_invoked;
pub(crate) use self::common::parse_status_ok;
pub(crate) use self::common::parse_submit_request_ids;
pub(crate) use self::common::parse_submit_request_ids_for_forward_hop;
pub(crate) use self::common::quoted_attr_value;
pub(crate) use self::common::request_block_matches_action;
pub(crate) use self::common::single_element_text;
pub use self::common::split_slash_segments;
pub(crate) use self::common::status_data;
pub(crate) use self::common::tag_attr;
pub(crate) use self::common::tag_attr_names;
pub use self::common::valid_attribute_name;
pub use self::common::valid_obs_filename;
pub use self::common::valid_obs_filename_for_delete;
pub(crate) use self::common::validate_base;
pub use self::common::FACTORY_PROJECT;
pub use self::common::OBS_API_BASE;
pub use self::common::SUPPORTED_PRODUCTS;
pub use self::forward_check::ForwardCheckResult;
pub use self::forward_check::ForwardCheckVerdict;
pub(crate) use self::meta::validate_meta_devel_package;
pub(crate) use self::meta::validate_meta_devel_project;
pub use self::meta::validate_meta_file_grantees;
pub(crate) use self::meta::validate_meta_scmsync;
pub(crate) use self::meta::validate_meta_url;
pub(crate) use self::meta::validate_repository_entry;
pub use self::meta::validate_role;
pub use self::payload::AddRolePayload;
pub use self::payload::ChangeDevelPayload;
pub use self::payload::DeletePayload;
pub use self::payload::DeleteTarget;
pub use self::payload::FiledMaintenanceIncident;
pub use self::payload::FiledRequest;
pub use self::payload::FreshnessOutcome;
pub use self::payload::MaintainedInstance;
pub use self::payload::MaintainershipReadError;
pub use self::payload::MaintainershipReader;
pub use self::payload::MaintenanceBranchOptions;
pub use self::payload::MaintenanceBranchResult;
pub use self::payload::MaintenanceIncidentPayload;
pub use self::payload::MaintenanceIncidentResult;
pub use self::payload::MaintenanceReleasePayload;
pub use self::payload::NoRecordedDevel;
pub use self::payload::ReleasePayload;
pub use self::payload::ScmHead;
pub use self::payload::ScmHeadResolver;
pub use self::payload::SourceUpdate;
pub use self::payload::SrFiling;
pub use self::payload::{ForwardLine, ForwardedDescription, SrPayload};
pub use self::prjconf::format_prjconf_report;
pub use self::prjconf::prjconf_finding_line;
pub use self::prjconf::prjconf_skipped_line;
pub use self::prjconf::PrjconfCleanResult;
pub use self::prjconf::PrjconfFinding;
pub use self::prjconf::PrjconfFindingKind;
pub use self::prjconf::PrjconfInjectResult;
pub use self::prjconf::PrjconfSeverity;
pub use self::prjconf::PrjconfSkipped;
pub use self::prjconf::PrjconfValidation;
pub(crate) use self::remote::expanded_files;
pub(crate) use self::remote::expanded_files_certainly_differ;
pub(crate) use self::remote::expanded_files_match;
pub(crate) use self::remote::expanded_files_uncertain;
pub(crate) use self::remote::parse_directory;
pub(crate) use self::remote::parse_directory_rev;
pub(crate) use self::remote::parse_link;
pub(crate) use self::remote::parse_linkinfo;
pub use self::remote::parse_package_meta;
pub(crate) use self::remote::parse_package_names;
pub use self::remote::parse_project_meta;
pub(crate) use self::remote::parse_revision;
pub(crate) use self::remote::validate_equality_search_term;
pub(crate) use self::remote::validate_search_term;
pub(crate) use self::remote::LinkRef;
pub(crate) use self::remote::MAX_LINK_DEPTH;
pub use self::request::parse_comments;
pub use self::request::parse_request;
pub use self::request::parse_request_collection;
pub(crate) use self::request::validate_request_id;
pub use self::request::AcceptCleanup;
pub use self::request::AcceptCleanupOutcome;
pub use self::request::AcceptInfo;
pub use self::request::ActionStaleness;
pub use self::request::CleanupStep;
pub use self::request::ForwardActionResult;
pub use self::request::ForwardResult;
pub use self::request::Request;
pub use self::request::RequestAction;
pub use self::request::RequestComment;
pub use self::request::RequestHistory;
pub use self::request::RequestPriority;
pub use self::request::RequestReview;
pub use self::request::RequestSearch;
pub use self::request::RequestStaleness;
pub use self::request::RequestStalenessVerdict;
pub use self::request::RequestState;
pub use self::request::RequestStateInfo;
pub use self::request::ReviewState;
pub use self::request::ReviewTarget;
pub use self::request::XpathQuery;
pub use self::services::ServiceDef;
pub use self::services::ServiceParam;
pub use self::services::ServiceTrigger;
pub use self::staging::StagedRequest;
pub use self::staging::StagingProject;
pub use self::staging::StagingReadOptions;
pub use self::types::changelog_names_cve;
pub(crate) use self::types::ActionShape;
pub(crate) use self::types::ActionTarget;
pub use self::types::AddChannelsOptions;
pub use self::types::AddContainersOptions;
pub use self::types::AggregateOptions;
pub use self::types::BranchOptions;
pub use self::types::BranchResult;
pub use self::types::BuildFlag;
pub use self::types::CommitFileEntry;
pub use self::types::CommitFilelistOptions;
pub use self::types::CommitFilelistResponse;
pub use self::types::CopyOptions;
pub use self::types::CopyProjectOptions;
pub use self::types::CreatePackageOptions;
pub use self::types::CreateTokenOptions;
pub use self::types::CreatedToken;
pub use self::types::CrossInstanceCopyResult;
pub use self::types::CveId;
pub use self::types::DeletePackageOptions;
pub use self::types::DeleteProjectOptions;
pub use self::types::DevelGuardBypass;
pub use self::types::DevelRecord;
pub use self::types::DevelSource;
pub use self::types::DirectoryListing;
pub use self::types::DownloadMaster;
pub use self::types::DryRun;
pub use self::types::ExpandedLink;
pub use self::types::ExpandedLinkLevel;
pub use self::types::FilePatch;
pub use self::types::FilePatchStatus;
pub use self::types::HistoryEntry;
pub use self::types::LinkOptions;
pub use self::types::LinkRevision;
pub use self::types::NamedRole;
pub use self::types::Owner;
pub use self::types::PackageDiff;
pub use self::types::PackageDiffStatus;
pub use self::types::PackageMatch;
pub use self::types::PackageMeta;
pub use self::types::Person;
pub use self::types::ProductVersion;
pub use self::types::ProjectMatch;
pub use self::types::ProjectMeta;
pub use self::types::ReleaseOptions;
pub use self::types::ReleaseTarget;
pub use self::types::Repository;
pub use self::types::RepositoryDownload;
pub use self::types::RevisionPatch;
pub use self::types::RevisionRange;
pub use self::types::RevisionSpec;
pub use self::types::RoleGrant;
pub use self::types::ScmsyncProjectList;
pub use self::types::ServiceCode;
pub use self::types::ServiceState;
pub use self::types::SourceFile;
pub use self::types::TokenEntry;
pub use self::types::TokenOperation;
pub use self::types::WipeBinariesOptions;
pub use self::types::WipeCode;

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    /// `obs` does not depend on `changelog`: no non-test line under
    /// `src/obs/` names `crate::changelog`, in any spelling — a plain
    /// path, a grouped import, or a path with whitespace between its
    /// parts. `changelog` reads OBS state through `ObsClient`; the
    /// dependency runs that way only.
    #[test]
    fn obs_has_no_changelog_import_outside_tests() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("obs");
        let mut files = Vec::new();
        collect_rs_files(&root, &mut files);
        files.sort();
        let mut offenders = Vec::new();
        for file in files {
            if is_test_only_module(&file) {
                continue;
            }
            let text = fs::read_to_string(&file).expect("obs source reads");
            let test_ranges = test_module_ranges(&text);
            for (index, line) in logical_lines(&text) {
                let in_test = test_ranges
                    .iter()
                    .any(|(start, end)| index >= *start && index <= *end);
                if !in_test && line_names_crate_changelog(&line) {
                    offenders.push(format!("{}:{}: {}", file.display(), index + 1, line.trim()));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "non-test lines under src/obs/ name crate::changelog:\n{}",
            offenders.join("\n")
        );
    }

    /// `changelog` imports `obs` only for `ObsClient`: no non-test
    /// line under `src/changelog/` names `crate::obs` for anything
    /// else, in any spelling — a plain path, a grouped import, the
    /// `obs` module itself, or a `test_support` path outside a
    /// `#[cfg(test)]` module.
    #[test]
    fn changelog_imports_obs_only_for_obs_client_outside_tests() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("changelog");
        let mut files = Vec::new();
        collect_rs_files(&root, &mut files);
        files.sort();
        let mut offenders = Vec::new();
        for file in files {
            if is_test_only_module(&file) {
                continue;
            }
            let text = fs::read_to_string(&file).expect("changelog source reads");
            let test_ranges = test_module_ranges(&text);
            for (index, line) in logical_lines(&text) {
                let in_test = test_ranges
                    .iter()
                    .any(|(start, end)| index >= *start && index <= *end);
                if !in_test && line_imports_obs_beyond_obs_client(&line) {
                    offenders.push(format!("{}:{}: {}", file.display(), index + 1, line.trim()));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "non-test lines under src/changelog/ import crate::obs for more than ObsClient:\n{}",
            offenders.join("\n")
        );
    }

    fn collect_rs_files(dir: &Path, files: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).expect("obs dir reads") {
            let path = entry.expect("obs dir entry reads").path();
            if path.is_dir() {
                collect_rs_files(&path, files);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push(path);
            }
        }
    }

    /// The (start, end) line ranges of the `#[cfg(test)]` modules
    /// in a file, 0-based and inclusive: a `mod` opened under a
    /// `#[cfg(test)]` attribute runs to its closing brace. The
    /// attribute applies to the first item after it, however many
    /// attributes or doc lines sit between them; an item that is
    /// not a module ends the search, so a later module stays
    /// outside the range.
    fn test_module_ranges(text: &str) -> Vec<(usize, usize)> {
        let stripped = strip_text(text);
        let lines: Vec<&str> = stripped.lines().collect();
        let mut ranges = Vec::new();
        let mut index = 0;
        while index < lines.len() {
            if lines[index].contains("#[cfg(test)]") {
                if let Some(item) = attribute_item_line(&lines, index) {
                    if declared_inline_module(lines[item]).is_some() {
                        let mut depth = 0i32;
                        let mut k = item;
                        let mut closed = false;
                        while k < lines.len() {
                            depth += lines[k].matches('{').count() as i32;
                            depth -= lines[k].matches('}').count() as i32;
                            if depth == 0 {
                                ranges.push((item, k));
                                closed = true;
                                break;
                            }
                            k += 1;
                        }
                        if !closed {
                            ranges.push((item, lines.len().saturating_sub(1)));
                        }
                        index = k + 1;
                        continue;
                    }
                    if declared_module(lines[item]).is_some() {
                        ranges.push((item, item));
                        index = item + 1;
                        continue;
                    }
                    index = item + 1;
                    continue;
                }
            }
            index += 1;
        }
        ranges
    }

    /// The line of the first item after the `#[cfg(test)]`
    /// attribute at `attr`: blank lines, further attributes and
    /// doc lines do not count, so the item is the first line
    /// holding anything else. `None` when no item follows.
    fn attribute_item_line(lines: &[&str], attr: usize) -> Option<usize> {
        let mut j = attr;
        while j < lines.len() {
            let code = lines[j].trim();
            if code.is_empty() || line_is_attribute_only(code) {
                j += 1;
                continue;
            }
            return Some(j);
        }
        None
    }

    /// True when the line holds only attributes (`#[...]`,
    /// possibly several): nothing follows the closing `]` but
    /// whitespace.
    fn line_is_attribute_only(code: &str) -> bool {
        let mut rest = code.trim_start();
        if !rest.starts_with("#[") {
            return false;
        }
        while let Some(after) = rest.strip_prefix("#[") {
            let mut depth = 1;
            let mut end = None;
            for (i, ch) in after.char_indices() {
                match ch {
                    '[' => depth += 1,
                    ']' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(end) = end else {
                return false;
            };
            rest = after[end + 1..].trim_start();
            if rest.is_empty() {
                return true;
            }
            if !rest.starts_with("#[") {
                return false;
            }
        }
        false
    }

    /// The logical lines of a file for the pin scans, as
    /// (first source line, text) pairs: a `use` whose `{` group
    /// is still open continues onto the following lines until
    /// the group closes, so a grouped import split across lines
    /// reads as one line, and so does a path split across lines.
    /// Other lines pass through unchanged.
    /// String literals, char literals and comments are blanked
    /// first, so a brace or path inside one cannot move the
    /// join or trip a pin; newlines are kept, so the first
    /// source line of each logical line stays exact.
    fn logical_lines(text: &str) -> Vec<(usize, String)> {
        let stripped = strip_text(text);
        let lines: Vec<&str> = stripped.lines().collect();
        let mut out = Vec::new();
        let mut index = 0;
        while index < lines.len() {
            let mut joined = lines[index].to_string();
            let mut end = index;
            while end + 1 < lines.len()
                && (use_group_open(&joined) || path_split_across_lines(&joined, lines[end + 1]))
            {
                end += 1;
                joined.push(' ');
                joined.push_str(lines[end]);
            }
            out.push((index, joined));
            index = end + 1;
        }
        out
    }

    /// True when a path runs on from `line` onto `next`: the line
    /// ends mid-path (`crate::`) or ends with a path segment and
    /// the next line opens with the `::` that continues it, so
    /// the two lines read as one. A `::` at the start of the next
    /// line on its own does not join: the previous line must end
    /// with a segment the `::` can continue.
    fn path_split_across_lines(line: &str, next: &str) -> bool {
        let tokens = line_tokens(line);
        let ends_mid_path =
            tokens.len() >= 2 && tokens[tokens.len() - 2] == ":" && tokens[tokens.len() - 1] == ":";
        let next_tokens = line_tokens(next);
        let next_opens_with_separator =
            next_tokens.len() >= 2 && next_tokens[0] == ":" && next_tokens[1] == ":";
        let ends_with_segment = tokens.last().is_some_and(|token| {
            token
                .chars()
                .next()
                .is_some_and(|first| first.is_alphabetic() || first == '_')
        });
        ends_mid_path || (next_opens_with_separator && ends_with_segment)
    }

    /// True when a `use` in `text` opens a `{` group that has
    /// not closed yet and whose statement has not ended: the
    /// group runs onto the following lines. A line can hold
    /// several `use` statements, so every statement is checked:
    /// a `;` ends one statement and the scan continues with
    /// the next.
    fn use_group_open(text: &str) -> bool {
        let tokens = line_tokens(text);
        let mut index = 0;
        while index < tokens.len() {
            let Some(offset) = tokens[index..].iter().position(|token| token == "use") else {
                return false;
            };
            let mut depth = 0;
            let mut j = index + offset + 1;
            while j < tokens.len() {
                match tokens[j].as_str() {
                    "{" => depth += 1,
                    "}" => depth -= 1,
                    ";" if depth == 0 => break,
                    _ => {}
                }
                j += 1;
            }
            if depth > 0 {
                return true;
            }
            index = j + 1;
        }
        false
    }

    /// A file with its string literals, char literals, `//`
    /// comments and `/* */` block comments blanked, newlines
    /// kept: the stripped text has the same lines as the
    /// original, so a line number in one is a line number in
    /// the other. Block comments nest, and block comments and
    /// raw strings can run over several lines, so the scan
    /// keeps its state across the whole file instead of
    /// working line by line.
    fn strip_text(text: &str) -> String {
        let chars: Vec<char> = text.chars().collect();
        let mut out = String::with_capacity(text.len());
        let mut i = 0;
        while i < chars.len() {
            let ch = chars[i];
            if ch == '/' && chars.get(i + 1) == Some(&'/') {
                while i < chars.len() && chars[i] != '\n' {
                    out.push(' ');
                    i += 1;
                }
                continue;
            }
            if ch == '/' && chars.get(i + 1) == Some(&'*') {
                let mut depth = 1;
                out.push(' ');
                out.push(' ');
                i += 2;
                while i < chars.len() && depth > 0 {
                    if chars[i] == '\n' {
                        out.push('\n');
                        i += 1;
                        continue;
                    }
                    if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                        depth += 1;
                        out.push(' ');
                        out.push(' ');
                        i += 2;
                        continue;
                    }
                    if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                        depth -= 1;
                        out.push(' ');
                        out.push(' ');
                        i += 2;
                        continue;
                    }
                    out.push(' ');
                    i += 1;
                }
                continue;
            }
            if ch == '"' {
                out.push(' ');
                i += 1;
                while i < chars.len() && chars[i] != '\n' {
                    if chars[i] == '\\' {
                        out.push(' ');
                        i += 1;
                        if i < chars.len() && chars[i] != '\n' {
                            out.push(' ');
                            i += 1;
                        }
                        continue;
                    }
                    if chars[i] == '"' {
                        out.push(' ');
                        i += 1;
                        break;
                    }
                    out.push(' ');
                    i += 1;
                }
                continue;
            }
            if ch == 'r' {
                let mut j = i + 1;
                let mut hashes = 0;
                while chars.get(j) == Some(&'#') {
                    hashes += 1;
                    j += 1;
                }
                if chars.get(j) == Some(&'"') {
                    for _ in i..=j {
                        out.push(' ');
                    }
                    i = j + 1;
                    while i < chars.len() {
                        if chars[i] == '\n' {
                            out.push('\n');
                            i += 1;
                            continue;
                        }
                        if chars[i] == '"' {
                            let mut k = i + 1;
                            let mut h = 0;
                            while h < hashes && chars.get(k) == Some(&'#') {
                                h += 1;
                                k += 1;
                            }
                            if h == hashes {
                                for _ in i..k {
                                    out.push(' ');
                                }
                                i = k;
                                break;
                            }
                        }
                        out.push(' ');
                        i += 1;
                    }
                    continue;
                }
            }
            if ch == '\'' {
                // A `'` opens a char literal only when its closing
                // quote is one character (or one escape) ahead;
                // anything else is a lifetime tick, left in place
                // so a path between two ticks stays visible.
                let mut j = i + 1;
                if chars.get(j) == Some(&'\\') {
                    j += 1;
                    if chars.get(j) == Some(&'u') {
                        j += 1;
                        if chars.get(j) == Some(&'{') {
                            while j < chars.len() && chars[j] != '}' {
                                j += 1;
                            }
                            j += 1;
                        }
                    } else if chars.get(j) == Some(&'x') {
                        j += 3;
                    } else if j < chars.len() && chars[j] != '\n' {
                        j += 1;
                    }
                } else if j < chars.len() && chars[j] != '\n' {
                    j += 1;
                }
                if chars.get(j) == Some(&'\'') {
                    for _ in i..=j {
                        out.push(' ');
                    }
                    i = j + 1;
                    continue;
                }
            }
            out.push(ch);
            i += 1;
        }
        out
    }

    /// A line with its string literals, char literals and
    /// comments stripped, so a brace or path inside one cannot
    /// move a count or trip a pin. A line on its own cannot tell
    /// whether a block comment started above it; file scans strip
    /// the whole file with `strip_text` first.
    fn strip_strings_and_comments(line: &str) -> String {
        strip_text(line)
    }

    /// The tokens of a line: identifiers and single punctuation
    /// characters, whitespace dropped, so a path reads the same
    /// however it is spaced.
    fn line_tokens(line: &str) -> Vec<String> {
        let mut tokens = Vec::new();
        let mut current = String::new();
        for ch in line.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                current.push(ch);
            } else {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
                if !ch.is_whitespace() {
                    tokens.push(ch.to_string());
                }
            }
        }
        if !current.is_empty() {
            tokens.push(current);
        }
        tokens
    }

    /// True when a line names `crate::changelog`: a plain path, a
    /// grouped `crate::{changelog ...}` import, or the same path with
    /// whitespace between its parts. A `changelog` segment under
    /// another path (`crate::foo::changelog`) does not count, and a
    /// path inside a string literal or comment does not count.
    fn line_names_crate_changelog(line: &str) -> bool {
        let cleaned = strip_strings_and_comments(line);
        let tokens = line_tokens(&cleaned);
        let mut i = 0;
        while i + 2 < tokens.len() {
            if tokens[i] == "crate" && tokens[i + 1] == ":" && tokens[i + 2] == ":" {
                if i + 3 < tokens.len() && tokens[i + 3] == "changelog" {
                    return true;
                }
                if i + 3 < tokens.len()
                    && tokens[i + 3] == "{"
                    && group_names_changelog(&tokens, i + 4)
                {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    /// True when a `{ ... }` use group starting at `tokens[start]`
    /// (just past the `{`) imports `changelog` from `crate`: an item
    /// whose first segment is `changelog`, or `self::changelog`.
    fn group_names_changelog(tokens: &[String], start: usize) -> bool {
        let mut depth = 1;
        let mut item_start = true;
        let mut j = start;
        while j < tokens.len() && depth > 0 {
            match tokens[j].as_str() {
                "{" => {
                    depth += 1;
                    item_start = false;
                }
                "}" => {
                    depth -= 1;
                    item_start = false;
                }
                "," if depth == 1 => item_start = true,
                "changelog" if depth == 1 && item_start => return true,
                "self"
                    if depth == 1
                        && item_start
                        && tokens.get(j + 1).is_some_and(|t| t == ":")
                        && tokens.get(j + 2).is_some_and(|t| t == ":")
                        && tokens.get(j + 3).is_some_and(|t| t == "changelog") =>
                {
                    return true;
                }
                _ => {
                    if depth == 1 {
                        item_start = false;
                    }
                }
            }
            j += 1;
        }
        false
    }

    /// True when a line imports from `crate::obs` anything other than
    /// `ObsClient`: a plain `crate::obs::<Other>` path, a grouped
    /// import naming anything but `ObsClient`, or the `obs` module
    /// itself. `ObsClient`, however spelled — plain, grouped,
    /// aliased, or with whitespace between the path parts — does not
    /// count, and an `obs` segment under another path
    /// (`crate::foo::obs`) does not count. A path inside a string
    /// literal or comment does not count.
    fn line_imports_obs_beyond_obs_client(line: &str) -> bool {
        let cleaned = strip_strings_and_comments(line);
        let tokens = line_tokens(&cleaned);
        let mut i = 0;
        while i + 2 < tokens.len() {
            if tokens[i] == "crate" && tokens[i + 1] == ":" && tokens[i + 2] == ":" {
                if i + 3 < tokens.len()
                    && tokens[i + 3] == "obs"
                    && obs_use_is_beyond_obs_client(&tokens, i + 4)
                {
                    return true;
                }
                if i + 3 < tokens.len()
                    && tokens[i + 3] == "{"
                    && crate_group_imports_obs_beyond_obs_client(&tokens, i + 4)
                {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    /// True when an `obs` segment, with the tokens at `after_obs`
    /// following it, is used for anything but `ObsClient`: the `obs`
    /// module itself, an `obs::<Other>` path, or an `obs::{...}`
    /// group naming anything but `ObsClient`.
    fn obs_use_is_beyond_obs_client(tokens: &[String], after_obs: usize) -> bool {
        let double_colon = tokens.get(after_obs).is_some_and(|t| t == ":")
            && tokens.get(after_obs + 1).is_some_and(|t| t == ":");
        if !double_colon {
            return true;
        }
        match tokens.get(after_obs + 2).map(String::as_str) {
            Some("ObsClient") => false,
            Some("{") => group_under_obs_beyond_obs_client(tokens, after_obs + 3),
            _ => true,
        }
    }

    /// True when a `{ ... }` use group under `obs`, starting at
    /// `tokens[start]` (just past the `{`), imports anything but
    /// `ObsClient`: an item whose first segment is not `ObsClient`,
    /// or `self` naming the `obs` module itself.
    fn group_under_obs_beyond_obs_client(tokens: &[String], start: usize) -> bool {
        let mut depth = 1;
        let mut item_start = true;
        let mut j = start;
        while j < tokens.len() && depth > 0 {
            match tokens[j].as_str() {
                "{" => {
                    depth += 1;
                    item_start = false;
                }
                "}" => {
                    depth -= 1;
                    item_start = false;
                }
                "," if depth == 1 => item_start = true,
                "ObsClient" if depth == 1 && item_start => {
                    item_start = false;
                }
                "self"
                    if depth == 1
                        && item_start
                        && tokens.get(j + 1).is_some_and(|t| t == ":")
                        && tokens.get(j + 2).is_some_and(|t| t == ":")
                        && tokens.get(j + 3).is_some_and(|t| t == "ObsClient") =>
                {
                    item_start = false;
                }
                _ if depth == 1 && item_start => return true,
                _ => {
                    if depth == 1 {
                        item_start = false;
                    }
                }
            }
            j += 1;
        }
        false
    }

    /// True when a `{ ... }` use group starting at `tokens[start]`
    /// (just past the `{`) imports `obs` for anything but `ObsClient`:
    /// the `obs` module itself, an `obs::<Other>` path, or an
    /// `obs::{...}` group naming anything but `ObsClient`.
    fn crate_group_imports_obs_beyond_obs_client(tokens: &[String], start: usize) -> bool {
        let mut depth = 1;
        let mut item_start = true;
        let mut j = start;
        while j < tokens.len() && depth > 0 {
            match tokens[j].as_str() {
                "{" => {
                    depth += 1;
                    item_start = false;
                }
                "}" => {
                    depth -= 1;
                    item_start = false;
                }
                "," if depth == 1 => item_start = true,
                "obs" if depth == 1 && item_start => {
                    if obs_use_is_beyond_obs_client(tokens, j + 1) {
                        return true;
                    }
                    item_start = false;
                }
                "self"
                    if depth == 1
                        && item_start
                        && tokens.get(j + 1).is_some_and(|t| t == ":")
                        && tokens.get(j + 2).is_some_and(|t| t == ":")
                        && tokens.get(j + 3).is_some_and(|t| t == "obs") =>
                {
                    if obs_use_is_beyond_obs_client(tokens, j + 4) {
                        return true;
                    }
                    item_start = false;
                }
                _ => {
                    if depth == 1 {
                        item_start = false;
                    }
                }
            }
            j += 1;
        }
        false
    }

    /// The module name a `mod <name>;` declaration on the line
    /// names, if the line is one.
    fn declared_module(code: &str) -> Option<String> {
        let tokens = line_tokens(code);
        let mut k = 0;
        while k + 2 < tokens.len() {
            if tokens[k] == "mod" && tokens[k + 2] == ";" {
                return Some(tokens[k + 1].clone());
            }
            k += 1;
        }
        None
    }

    /// The module name a `mod <name> {` declaration on the line
    /// names, if the line is one.
    fn declared_inline_module(code: &str) -> Option<String> {
        let tokens = line_tokens(code);
        let mut k = 0;
        while k + 2 < tokens.len() {
            if tokens[k] == "mod" && tokens[k + 2] == "{" {
                return Some(tokens[k + 1].clone());
            }
            k += 1;
        }
        None
    }

    /// True when `file` is a test-only module: the module file
    /// that declares it carries the declaration under
    /// `#[cfg(test)]` (`#[cfg(test)] mod test_support;` declares
    /// `test_support.rs` test-only, though the file itself
    /// carries no attribute).
    fn is_test_only_module(file: &Path) -> bool {
        let Some(stem) = file.file_stem().and_then(|stem| stem.to_str()) else {
            return false;
        };
        let Some(parent) = file.parent() else {
            return false;
        };
        let declaring = [parent.join("mod.rs"), parent.with_extension("rs")];
        declaring.iter().any(|candidate| {
            candidate.as_path() != file
                && fs::read_to_string(candidate)
                    .is_ok_and(|text| declares_test_only_module(&text, stem))
        })
    }

    /// True when `text` declares `stem` as a module under
    /// `#[cfg(test)]`: the first module declaration after an
    /// attribute names `stem`. A later declaration on the next
    /// lines does not count — the attribute applies to the item
    /// directly after it, so a plain module listed after a
    /// test-only one stays a plain module — but a second
    /// attribute further down the file still declares its own
    /// module test-only.
    fn declares_test_only_module(text: &str, stem: &str) -> bool {
        let stripped = strip_text(text);
        let lines: Vec<&str> = stripped.lines().collect();
        let mut index = 0;
        while index < lines.len() {
            if lines[index].contains("#[cfg(test)]") {
                if let Some(item) = attribute_item_line(&lines, index) {
                    if let Some(name) =
                        declared_module(lines[item]).or_else(|| declared_inline_module(lines[item]))
                    {
                        if name == stem {
                            return true;
                        }
                    }
                    index = item + 1;
                    continue;
                }
            }
            index += 1;
        }
        false
    }

    #[test]
    fn line_names_crate_changelog_catches_grouped_and_spaced_paths() {
        assert!(line_names_crate_changelog(
            "use crate::changelog::ValidationReport;"
        ));
        assert!(line_names_crate_changelog(
            "use crate::{changelog::ValidationReport};"
        ));
        assert!(line_names_crate_changelog("use crate::{changelog as c};"));
        assert!(line_names_crate_changelog(
            "use crate :: changelog :: ValidationReport;"
        ));
        assert!(line_names_crate_changelog("use crate::{other, changelog};"));
        assert!(line_names_crate_changelog("use crate::{self::changelog};"));
        assert!(line_names_crate_changelog("let x = crate::changelog::FOO;"));
        assert!(!line_names_crate_changelog("use crate::foo::changelog;"));
        assert!(!line_names_crate_changelog("use crate::{foo::changelog};"));
        assert!(!line_names_crate_changelog(
            "use crate::changelog_names_cve;"
        ));
        assert!(!line_names_crate_changelog(
            "pub use self::types::changelog_names_cve;"
        ));
        assert!(line_names_crate_changelog(
            "use crate::{\n    changelog::ValidationReport,\n};"
        ));
        assert!(line_names_crate_changelog(
            "use crate::{\n    other,\n    changelog,\n};"
        ));
        assert!(!line_names_crate_changelog(
            "let _probe = \"crate::changelog\";"
        ));
        assert!(!line_names_crate_changelog(
            "// see crate::changelog for the report shape"
        ));
        assert!(!line_names_crate_changelog("/* crate::changelog */"));
        assert!(!line_names_crate_changelog("let changelog = 1;"));
    }

    #[test]
    fn line_imports_obs_beyond_obs_client_catches_other_obs_uses() {
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::obs::ObsClient;"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::obs::{ObsClient};"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::obs::{self::ObsClient};"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::obs::ObsClient as Client;"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::{obs::ObsClient};"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::{obs::{ObsClient}};"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::{self::obs::ObsClient};"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate :: obs :: ObsClient;"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "let c = crate::obs::ObsClient::new();"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::obs_name::{spelling_key};"
        ));
        assert!(!line_imports_obs_beyond_obs_client("use crate::foo::obs;"));
        assert!(line_imports_obs_beyond_obs_client(
            "use crate::obs::test_support::FakeHttp;"
        ));
        assert!(line_imports_obs_beyond_obs_client("use crate::obs::Foo;"));
        assert!(line_imports_obs_beyond_obs_client("use crate::obs;"));
        assert!(line_imports_obs_beyond_obs_client("use crate::obs as o;"));
        assert!(line_imports_obs_beyond_obs_client("use crate::{obs};"));
        assert!(line_imports_obs_beyond_obs_client("use crate::{obs as o};"));
        assert!(line_imports_obs_beyond_obs_client("use crate::{obs::Foo};"));
        assert!(line_imports_obs_beyond_obs_client(
            "use crate::obs::{ObsClient, Foo};"
        ));
        assert!(line_imports_obs_beyond_obs_client(
            "use crate::obs::{test_support};"
        ));
        assert!(line_imports_obs_beyond_obs_client(
            "use crate::obs::{self};"
        ));
        assert!(line_imports_obs_beyond_obs_client(
            "use crate::{self::obs::Foo};"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "use crate::{\n    obs::ObsClient,\n};"
        ));
        assert!(line_imports_obs_beyond_obs_client(
            "use crate::{\n    obs::PackageMeta,\n};"
        ));
        assert!(line_imports_obs_beyond_obs_client(
            "use crate::obs::{\n    ObsClient,\n    Foo,\n};"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "let _probe = \"crate::obs::Foo\";"
        ));
        assert!(!line_imports_obs_beyond_obs_client(
            "// use crate::obs::Foo"
        ));
        assert!(!line_imports_obs_beyond_obs_client("/* crate::obs::Foo */"));
        assert!(line_imports_obs_beyond_obs_client(
            "let x = crate::obs::FOO;"
        ));
    }

    #[test]
    fn declares_test_only_module_stops_at_the_first_module() {
        let text = "#[cfg(test)]\npub(crate) mod test_support;\npub(crate) mod types;\n";
        assert!(declares_test_only_module(text, "test_support"));
        assert!(!declares_test_only_module(text, "types"));
        let inline = "#[cfg(test)]\nmod tests {\nmod foo;\n";
        assert!(declares_test_only_module(inline, "tests"));
        assert!(!declares_test_only_module(inline, "foo"));
        let second = "#[cfg(test)]\npub(crate) mod test_support;\npub(crate) mod types;\n#[cfg(test)]\npub(crate) mod other;\n";
        assert!(declares_test_only_module(second, "test_support"));
        assert!(!declares_test_only_module(second, "types"));
        assert!(declares_test_only_module(second, "other"));
    }

    #[test]
    fn test_module_ranges_ignores_braces_in_block_comments() {
        let text = "#[cfg(test)]\nmod probe { /* { */ }\nuse crate::changelog::ValidationReport;\n";
        assert_eq!(test_module_ranges(text), vec![(1, 1)]);
    }

    #[test]
    fn test_module_ranges_reaches_a_module_below_attributes_and_docs() {
        let text = "#[cfg(test)]\n#[allow(dead_code)]\n/// docs\nmod probe {\n    use crate::changelog::ValidationReport;\n}\n";
        assert_eq!(test_module_ranges(text), vec![(3, 5)]);
        let plain = "#[cfg(test)]\nfn helper() {}\nmod production {\n}\n";
        assert_eq!(test_module_ranges(plain), vec![]);
    }

    #[test]
    fn logical_lines_joins_a_split_grouped_import() {
        let text =
            "use crate::{\n    changelog::ValidationReport,\n};\nuse crate::obs::ObsClient;\n";
        let logical = logical_lines(text);
        assert_eq!(logical.len(), 2);
        assert_eq!(logical[0].0, 0);
        assert!(line_names_crate_changelog(&logical[0].1));
        assert_eq!(logical[1].0, 3);
        let closed = "use crate::{a}; fn f() {\n    let x = 1;\n}\n";
        assert_eq!(logical_lines(closed).len(), 3);
    }

    #[test]
    fn lifetime_ticks_do_not_swallow_a_path() {
        assert!(line_names_crate_changelog(
            "fn probe<'a>(x: crate::changelog::ValidationReport<'a>) {}"
        ));
        assert!(line_names_crate_changelog(
            "struct Probe<'a> { field: crate::changelog::ValidationReport<'a> }"
        ));
        assert!(line_names_crate_changelog(
            "fn check<'a>(x: &'a str) -> &'a crate::changelog::ValidationReport { panic!(\"don't\") }"
        ));
        assert!(line_names_crate_changelog(
            "let _v: &'a crate::changelog::ValidationReport; let _s = \"don't\";"
        ));
        assert!(line_names_crate_changelog(
            "let _v: &'a crate::changelog::ValidationReport; let _s = \"dont\";"
        ));
        assert!(line_names_crate_changelog(
            "let c = '{'; let x = crate::changelog::ValidationReport;"
        ));
        assert!(!line_names_crate_changelog("let c = '{';"));
        assert!(line_names_crate_changelog(
            "let c = '\\x41'; let x = crate::changelog::ValidationReport;"
        ));
        assert!(line_names_crate_changelog(
            "let c = '\\u{1F600}'; let x = crate::changelog::ValidationReport;"
        ));
    }

    #[test]
    fn logical_lines_joins_a_second_use_group_on_one_line() {
        let text = "use crate::obs; use crate::{\n    changelog::ValidationReport,\n};\n";
        let logical = logical_lines(text);
        assert_eq!(logical.len(), 1);
        assert_eq!(logical[0].0, 0);
        assert!(line_names_crate_changelog(&logical[0].1));
        let closed = "use crate::obs; fn f() {\n    let x = 1;\n}\n";
        assert_eq!(logical_lines(closed).len(), 3);
    }

    #[test]
    fn logical_lines_joins_a_path_split_across_lines() {
        let text = "fn probe(_x: crate::\n    changelog::ValidationReport) {}\n";
        let logical = logical_lines(text);
        assert_eq!(logical.len(), 1);
        assert_eq!(logical[0].0, 0);
        assert!(line_names_crate_changelog(&logical[0].1));
        let other_way = "fn probe(_x: crate\n    ::changelog::ValidationReport) {}\n";
        let logical = logical_lines(other_way);
        assert_eq!(logical.len(), 1);
        assert!(line_names_crate_changelog(&logical[0].1));
        let joined = "fn probe(_x: crate::changelog::ValidationReport) {}\n";
        assert_eq!(logical_lines(joined).len(), 1);
    }

    #[test]
    fn logical_lines_joins_a_path_split_across_lines_after_a_non_ascii_segment() {
        let text = "fn probe(_x: th\u{e9}\n    ::changelog::ValidationReport) {}\n";
        let logical = logical_lines(text);
        assert_eq!(logical.len(), 1);
        assert_eq!(logical[0].0, 0);
    }

    #[test]
    fn logical_lines_do_not_join_a_leading_separator_after_a_closed_line() {
        let text = "fn probe() {\n    let x = 1;\n    ::changelog::ValidationReport;\n}\n";
        let logical = logical_lines(text);
        assert_eq!(logical.len(), 4);
        assert_eq!(logical[2].0, 2);
        assert!(!line_names_crate_changelog(&logical[2].1));
    }

    #[test]
    fn test_only_module_declaration_is_recognised() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("obs");
        assert!(is_test_only_module(&root.join("test_support.rs")));
        assert!(!is_test_only_module(&root.join("forward_check.rs")));
        assert!(!is_test_only_module(&root.join("mod.rs")));
        assert!(!is_test_only_module(&root.join("types.rs")));
    }
}

#[cfg(test)]
mod gitea_pin_tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    /// `obs` does not depend on `gitea`: no non-test line under
    /// `src/obs/` names `crate::gitea` (#618), in any spelling —
    /// a plain path, a grouped import, a path with whitespace
    /// between its parts, or one split across lines. The forward
    /// check reads its git side through `MaintainershipReader`,
    /// implemented for `GiteaClient` in `gitea.rs`.
    #[test]
    fn obs_has_no_gitea_import_outside_tests() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("obs");
        let mut files = Vec::new();
        collect_rs_files(&root, &mut files);
        files.sort();
        let mut offenders = Vec::new();
        for file in files {
            if is_test_only_module(&file) {
                continue;
            }
            let text = fs::read_to_string(&file).expect("obs source reads");
            let test_ranges = test_module_ranges(&text);
            let lines: Vec<&str> = text.lines().collect();
            for index in crate_gitea_lines(&text) {
                let in_test = test_ranges
                    .iter()
                    .any(|(start, end)| index >= *start && index <= *end);
                if !in_test {
                    offenders.push(format!(
                        "{}:{}: {}",
                        file.display(),
                        index + 1,
                        lines[index].trim()
                    ));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "non-test lines under src/obs/ name crate::gitea:\n{}",
            offenders.join("\n")
        );
    }

    fn collect_rs_files(dir: &Path, files: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).expect("obs dir reads") {
            let path = entry.expect("obs dir entry reads").path();
            if path.is_dir() {
                collect_rs_files(&path, files);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push(path);
            }
        }
    }

    /// The (start, end) line ranges of the `#[cfg(test)]` modules
    /// in a file, 0-based and inclusive: a `mod` opened under a
    /// `#[cfg(test)]` attribute runs to its closing brace.
    fn test_module_ranges(text: &str) -> Vec<(usize, usize)> {
        let lines: Vec<String> = stripped_lines(text);
        let mut ranges = Vec::new();
        let mut index = 0;
        while index < lines.len() {
            if lines[index].contains("#[cfg(test)]") {
                let mut j = index;
                while j < lines.len() {
                    let code = &lines[j];
                    if code.contains("mod ") && code.contains('{') {
                        let mut depth = 0i32;
                        let mut k = j;
                        let mut closed = false;
                        while k < lines.len() {
                            let code = &lines[k];
                            depth += code.matches('{').count() as i32;
                            depth -= code.matches('}').count() as i32;
                            if depth == 0 {
                                ranges.push((j, k));
                                closed = true;
                                break;
                            }
                            k += 1;
                        }
                        if !closed {
                            ranges.push((j, lines.len().saturating_sub(1)));
                        }
                        index = k;
                        break;
                    }
                    if declared_module(code).is_some() {
                        ranges.push((j, j));
                        index = j;
                        break;
                    }
                    // Blank lines, doc comments (empty once stripped)
                    // and further attributes sit between the attribute
                    // and its module; any other item ends the scan, so
                    // a later module is not swept under this attribute.
                    if is_attribute_only(code) {
                        j += 1;
                        continue;
                    }
                    break;
                }
            }
            index += 1;
        }
        ranges
    }

    /// A line with its string literals, char literals, `//`
    /// comment and `/* */` block comment stripped, so a brace or
    /// a path inside one cannot move the module-depth count or
    /// trip the pin. A block comment opened on the line is
    /// stripped to its end on the line.
    fn strip_strings_and_comments(line: &str) -> String {
        let mut block_depth = 0;
        strip_line(line, &mut block_depth)
    }

    /// The lines of `text` with string literals, char literals
    /// and comments stripped, tracking `/* */` block comments
    /// across lines: a comment opened on one line stays stripped
    /// until its closing `*/`, so a brace or a path inside one
    /// cannot move the module-depth count or trip the pin.
    fn stripped_lines(text: &str) -> Vec<String> {
        let mut block_depth = 0;
        text.lines()
            .map(|line| strip_line(line, &mut block_depth))
            .collect()
    }

    /// One line stripped as in `strip_strings_and_comments`,
    /// with `block_depth` tracking a `/* */` comment opened on an
    /// earlier line; `/*` nests, `*/` closes one level.
    fn strip_line(line: &str, block_depth: &mut u32) -> String {
        let bytes = line.as_bytes();
        let mut out = String::with_capacity(line.len());
        let mut i = 0;
        while i < bytes.len() {
            if *block_depth > 0 {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    *block_depth -= 1;
                    i += 2;
                    continue;
                }
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    *block_depth += 1;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                *block_depth += 1;
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            if bytes[i] == b'r'
                && i + 1 < bytes.len()
                && (bytes[i + 1] == b'"' || bytes[i + 1] == b'#')
            {
                let mut j = i + 1;
                let mut hashes = 0;
                while j < bytes.len() && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    j += 1;
                    while j < bytes.len() {
                        if bytes[j] == b'"' {
                            let mut k = j + 1;
                            let mut h = 0;
                            while h < hashes && k < bytes.len() && bytes[k] == b'#' {
                                h += 1;
                                k += 1;
                            }
                            if h == hashes {
                                j = k;
                                break;
                            }
                        }
                        j += 1;
                    }
                    i = j;
                    continue;
                }
            }
            if bytes[i] == b'\'' {
                if let Some(len) = char_literal_len(bytes, i) {
                    i += len;
                    continue;
                }
            }
            out.push(bytes[i] as char);
            i += 1;
        }
        out
    }

    /// The byte length of the char literal starting at `bytes[i]`
    /// (`'`), if it is one: `'x'`, an escape (`'\n'`, `'\x41'`,
    /// `'\u{41}'`). A lifetime (`&'a`) is not a char literal: the
    /// character after the quote is not followed by a closing
    /// quote, so the quote is kept and the tokens after it stay
    /// visible instead of being swallowed up to a later quote.
    fn char_literal_len(bytes: &[u8], i: usize) -> Option<usize> {
        let mut j = i + 1;
        if j >= bytes.len() {
            return None;
        }
        if bytes[j] == b'\\' {
            j += 1;
            if j >= bytes.len() {
                return None;
            }
            match bytes[j] {
                b'n' | b'r' | b't' | b'\\' | b'\'' | b'"' | b'0' => {
                    j += 1;
                }
                b'x' => {
                    if j + 3 >= bytes.len()
                        || !bytes[j + 1].is_ascii_hexdigit()
                        || !bytes[j + 2].is_ascii_hexdigit()
                    {
                        return None;
                    }
                    j += 3;
                }
                b'u' => {
                    if j + 1 >= bytes.len() || bytes[j + 1] != b'{' {
                        return None;
                    }
                    let mut k = j + 2;
                    while k < bytes.len() && bytes[k] != b'}' {
                        if !bytes[k].is_ascii_hexdigit() && bytes[k] != b'_' {
                            return None;
                        }
                        k += 1;
                    }
                    if k >= bytes.len() {
                        return None;
                    }
                    j = k + 1;
                }
                _ => return None,
            }
        } else if bytes[j] == b'\'' {
            return None;
        } else {
            let rest = std::str::from_utf8(&bytes[j..]).ok()?;
            let ch = rest.chars().next()?;
            if ch == '\n' {
                return None;
            }
            j += ch.len_utf8();
        }
        if j < bytes.len() && bytes[j] == b'\'' {
            Some(j + 1 - i)
        } else {
            None
        }
    }

    /// The tokens of a line: identifiers and single punctuation
    /// characters, whitespace dropped, so a path reads the same
    /// however it is spaced.
    fn line_tokens(line: &str) -> Vec<String> {
        let mut tokens = Vec::new();
        let mut current = String::new();
        for ch in line.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                current.push(ch);
            } else {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
                if !ch.is_whitespace() {
                    tokens.push(ch.to_string());
                }
            }
        }
        if !current.is_empty() {
            tokens.push(current);
        }
        tokens
    }

    /// True when a line names `crate::gitea`: a plain path, a
    /// grouped `crate::{gitea ...}` import, or the same path with
    /// whitespace between its parts. A `gitea` segment under
    /// another path (`crate::foo::gitea`) does not count. A mention
    /// inside a string literal, a `//` comment or a `/* */`
    /// block comment does not count.
    fn line_names_crate_gitea(line: &str) -> bool {
        !crate_gitea_indexes(&line_tokens(&strip_strings_and_comments(line))).is_empty()
    }

    /// The 0-based lines naming `crate::gitea` in `text`, one per
    /// occurrence: a plain path, a grouped import, a path with
    /// whitespace between its parts, or a path split across lines.
    /// Each entry is the line of the `gitea` token. Strings,
    /// `//` comments and `/* */` block comments are stripped
    /// first, so a mention inside one does not count.
    fn crate_gitea_lines(text: &str) -> Vec<usize> {
        let mut tokens = Vec::new();
        let mut token_lines = Vec::new();
        for (index, line) in stripped_lines(text).iter().enumerate() {
            for token in line_tokens(line) {
                tokens.push(token);
                token_lines.push(index);
            }
        }
        crate_gitea_indexes(&tokens)
            .into_iter()
            .map(|token| token_lines[token])
            .collect()
    }

    /// The token indexes of every `gitea` named as `crate::gitea`
    /// in `tokens`: a plain path, or an item of a `crate::{...}`
    /// group whose first segment is `gitea` (or `self::gitea`).
    fn crate_gitea_indexes(tokens: &[String]) -> Vec<usize> {
        let mut found = Vec::new();
        let mut i = 0;
        while i + 2 < tokens.len() {
            if tokens[i] == "crate" && tokens[i + 1] == ":" && tokens[i + 2] == ":" {
                if i + 3 < tokens.len() && tokens[i + 3] == "gitea" {
                    found.push(i + 3);
                } else if i + 3 < tokens.len() && tokens[i + 3] == "{" {
                    if let Some(j) = group_gitea_index(tokens, i + 4) {
                        found.push(j);
                    }
                }
            }
            i += 1;
        }
        found
    }

    /// The token index of the `gitea` in a `{ ... }` use group
    /// starting at `tokens[start]` (just past the `{`), if an item
    /// of the group imports it from `crate`: an item whose first
    /// segment is `gitea`, or `self::gitea`.
    fn group_gitea_index(tokens: &[String], start: usize) -> Option<usize> {
        let mut depth = 1;
        let mut item_start = true;
        let mut j = start;
        while j < tokens.len() && depth > 0 {
            match tokens[j].as_str() {
                "{" => {
                    depth += 1;
                    item_start = false;
                }
                "}" => {
                    depth -= 1;
                    item_start = false;
                }
                "," if depth == 1 => item_start = true,
                "gitea" if depth == 1 && item_start => return Some(j),
                "self"
                    if depth == 1
                        && item_start
                        && tokens.get(j + 1).is_some_and(|t| t == ":")
                        && tokens.get(j + 2).is_some_and(|t| t == ":")
                        && tokens.get(j + 3).is_some_and(|t| t == "gitea") =>
                {
                    return Some(j + 3);
                }
                _ => {
                    if depth == 1 {
                        item_start = false;
                    }
                }
            }
            j += 1;
        }
        None
    }

    /// The module name a `mod <name>;` declaration on the line
    /// names, if the line is one.
    fn declared_module(code: &str) -> Option<String> {
        let tokens = line_tokens(code);
        let mut k = 0;
        while k + 2 < tokens.len() {
            if tokens[k] == "mod" && tokens[k + 2] == ";" {
                return Some(tokens[k + 1].clone());
            }
            k += 1;
        }
        None
    }

    /// True when a stripped line holds nothing but `#[...]`
    /// attributes (or is blank): such lines sit between a
    /// `#[cfg(test)]` attribute and the item it covers, while any
    /// other item ends the attribute's reach. A line sharing its
    /// attribute with an item (`#[cfg(test)] use ...;`) is not
    /// attribute-only.
    fn is_attribute_only(code: &str) -> bool {
        let mut rest = code.trim();
        while let Some(after) = rest.strip_prefix("#[") {
            let mut depth = 1;
            let mut end = None;
            for (i, ch) in after.char_indices() {
                match ch {
                    '[' => depth += 1,
                    ']' => {
                        depth -= 1;
                        if depth == 0 {
                            end = Some(i);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(end) = end else {
                return false;
            };
            rest = after[end + 1..].trim_start();
        }
        rest.is_empty()
    }

    /// True when `file` is a test-only module: the module file
    /// that declares it carries the declaration under
    /// `#[cfg(test)]` (`#[cfg(test)] mod test_support;` declares
    /// `test_support.rs` test-only, though the file itself
    /// carries no attribute).
    fn is_test_only_module(file: &Path) -> bool {
        let Some(stem) = file.file_stem().and_then(|stem| stem.to_str()) else {
            return false;
        };
        let Some(parent) = file.parent() else {
            return false;
        };
        let declaring = [parent.join("mod.rs"), parent.with_extension("rs")];
        declaring.iter().any(|candidate| {
            candidate.as_path() != file
                && fs::read_to_string(candidate)
                    .is_ok_and(|text| declares_test_only_module(&text, stem))
        })
    }

    /// True when `text` declares `stem` as a module under
    /// `#[cfg(test)]`. Only the first `mod` declaration after the
    /// attribute counts: a later `mod` on the following lines is a
    /// separate item the attribute does not cover. Blank lines,
    /// doc comments and further attributes between the attribute
    /// and its module do not end the attribute's reach; any other
    /// item does.
    fn declares_test_only_module(text: &str, stem: &str) -> bool {
        let lines: Vec<String> = stripped_lines(text);
        let mut index = 0;
        while index < lines.len() {
            if lines[index].contains("#[cfg(test)]") {
                let mut j = index;
                while j < lines.len() {
                    let code = &lines[j];
                    if let Some(name) = declared_module(code) {
                        if name == stem {
                            return true;
                        }
                        break;
                    }
                    if is_attribute_only(code) {
                        j += 1;
                        continue;
                    }
                    break;
                }
            }
            index += 1;
        }
        false
    }

    #[test]
    fn line_names_crate_gitea_catches_grouped_and_spaced_paths() {
        assert!(line_names_crate_gitea("use crate::gitea::GiteaClient;"));
        assert!(line_names_crate_gitea("use crate::{gitea::GiteaClient};"));
        assert!(line_names_crate_gitea("use crate::{gitea as g};"));
        assert!(line_names_crate_gitea("use crate :: gitea :: GiteaClient;"));
        assert!(line_names_crate_gitea("use crate::{other, gitea};"));
        assert!(line_names_crate_gitea("use crate::{self::gitea};"));
        assert!(line_names_crate_gitea("let x = crate::gitea::FOO;"));
        assert!(!line_names_crate_gitea("use crate::foo::gitea;"));
        assert!(!line_names_crate_gitea("use crate::{foo::gitea};"));
        assert!(!line_names_crate_gitea("use crate::gitea_client;"));
        assert!(!line_names_crate_gitea("let gitea = 1;"));
        assert!(!line_names_crate_gitea("let s = \"crate::gitea\";"));
        assert!(!line_names_crate_gitea("// use crate::gitea::GiteaClient;"));
        assert!(!line_names_crate_gitea(
            "/* use crate::gitea::GiteaClient; */"
        ));
        assert!(!line_names_crate_gitea("/** Doc naming crate::gitea. */"));
        assert!(!line_names_crate_gitea(
            "let s = \"x\"; /* use crate::gitea::GiteaClient; */"
        ));
        assert!(strip_strings_and_comments("    obs: &'a ObsClient<'a>,").contains("ObsClient"));
        assert_eq!(strip_strings_and_comments("let c = '{';"), "let c = ;");
        assert_eq!(strip_strings_and_comments("let c = '\\n';"), "let c = ;");
        assert_eq!(strip_strings_and_comments("let c = '\\x41';"), "let c = ;");
        assert_eq!(
            strip_strings_and_comments("let c = '\\u{41}';"),
            "let c = ;"
        );
        assert_eq!(strip_strings_and_comments("let c = '\\'';"), "let c = ;");
        assert_eq!(
            crate_gitea_lines(
                "struct P<'a, 'b> { f: &'a crate::gitea::GiteaClient<'a>, o: &'b u8 }\n"
            ),
            vec![0]
        );
    }

    #[test]
    fn crate_gitea_lines_catches_multi_line_imports() {
        let grouped = "use crate::{\n    branch_marker::validate_git_branch_name_for_clone,\n    gitea::GiteaClient,\n    maintainership::parse_maintainership,\n};\n";
        assert_eq!(crate_gitea_lines(grouped), vec![2]);
        let grouped_packed = "use crate::{\n    branch_marker::validate_git_branch_name_for_clone, gitea::GiteaClient,\n    maintainership::parse_maintainership,\n};\n";
        assert_eq!(crate_gitea_lines(grouped_packed), vec![1]);
        let grouped_self = "use crate::{\n    self::gitea,\n};\n";
        assert_eq!(crate_gitea_lines(grouped_self), vec![1]);
        let split = "use crate::\n    gitea::GiteaClient;\n";
        assert_eq!(crate_gitea_lines(split), vec![1]);
        let clean = "use crate::{\n    branch_marker::validate_git_branch_name_for_clone,\n    maintainership::parse_maintainership,\n};\n";
        assert!(crate_gitea_lines(clean).is_empty());
        assert!(crate_gitea_lines("use crate::{foo::{gitea}};\n").is_empty());
        assert!(crate_gitea_lines("let s = \"crate::gitea\";\n").is_empty());
        assert!(crate_gitea_lines("// use crate::gitea::GiteaClient;\n").is_empty());
        assert!(crate_gitea_lines("/* use crate::gitea::GiteaClient; */\n").is_empty());
        assert!(crate_gitea_lines(
            "/* use crate::gitea::GiteaClient;\n   still a comment */\nuse crate::foo::Bar;\n"
        )
        .is_empty());
        assert_eq!(
            crate_gitea_lines(
                "/* use crate::gitea::GiteaClient; */\nuse crate::gitea::GiteaClient;\n"
            ),
            vec![1]
        );
    }

    #[test]
    fn block_comment_brace_does_not_extend_test_module_range() {
        let text = "#[cfg(test)]\nmod probe_hide {\n    /* { */\n    fn probe_fn() {}\n}\nuse crate::gitea::GiteaClient;\n";
        assert_eq!(test_module_ranges(text), vec![(1, 4)]);
        assert_eq!(crate_gitea_lines(text), vec![5]);
        let spanning = "#[cfg(test)]\nmod probe_hide {\n    /* {\n    still a comment */\n    fn probe_fn() {}\n}\nuse crate::gitea::GiteaClient;\n";
        assert_eq!(test_module_ranges(spanning), vec![(1, 5)]);
        assert_eq!(crate_gitea_lines(spanning), vec![6]);
    }

    #[test]
    fn test_only_module_declaration_is_recognised() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("obs");
        assert!(is_test_only_module(&root.join("test_support.rs")));
        assert!(!is_test_only_module(&root.join("forward_check.rs")));
        assert!(!is_test_only_module(&root.join("mod.rs")));
        assert!(!is_test_only_module(&root.join("types.rs")));
    }

    #[test]
    fn test_only_declaration_names_the_declared_module_only() {
        let text = "#[cfg(test)]\npub(crate) mod test_support;\npub(crate) mod types;\n";
        assert!(declares_test_only_module(text, "test_support"));
        assert!(!declares_test_only_module(text, "types"));
        assert!(declares_test_only_module(
            "#[cfg(test)] mod test_support;\n",
            "test_support"
        ));
        assert!(!declares_test_only_module(
            "#[cfg(test)] mod test_support;\n",
            "types"
        ));
        let commented = "/// Modules under #[cfg(test)] are test-only.\npub(crate) mod types;\n";
        assert!(!declares_test_only_module(commented, "types"));
        let commented_real = "/// Modules under #[cfg(test)] are test-only.\n#[cfg(test)]\npub(crate) mod test_support;\n";
        assert!(declares_test_only_module(commented_real, "test_support"));
        assert!(!declares_test_only_module(commented_real, "types"));
        let doc_lines = "#[cfg(test)]\n/// First doc line.\n/// Second doc line.\npub(crate) mod planted_probe2;\n";
        assert!(declares_test_only_module(doc_lines, "planted_probe2"));
        assert!(!declares_test_only_module(doc_lines, "types"));
        let attributed = "#[cfg(test)]\n#[allow(dead_code)]\npub(crate) mod planted_probe2;\n";
        assert!(declares_test_only_module(attributed, "planted_probe2"));
        let use_between = "#[cfg(test)]\nuse crate::foo::Bar;\npub(crate) mod planted_probe2;\n";
        assert!(!declares_test_only_module(use_between, "planted_probe2"));
        let shared_line = "#[cfg(test)] use crate::foo::Bar;\npub(crate) mod planted_probe2;\n";
        assert!(!declares_test_only_module(shared_line, "planted_probe2"));
    }
}
