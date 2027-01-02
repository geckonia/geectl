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
//! Credentials come from geectl's auth surface (`EnvObsAuth`:
//! Signature via `GEECTL_OBS_USERNAME` + `GEECTL_OBS_SSH_KEY`,
//! preferred — for api.opensuse.org the public key registers
//! in SUSE ID at id.suse.com, not on the OBS profile — or
//! Basic via `GEECTL_OBS_USERNAME` + `GEECTL_OBS_PASSWORD` or
//! `GEECTL_OBS_PASSWORD_FILE` as a fallback only, or an OBS API
//! token (Bearer) on instances supporting it; api.opensuse.org
//! rejects Bearer). Every remote operation needs
//! credentials (see Credentials in `docs/architecture.md`): client
//! construction refuses without them, before any backend is
//! contacted. No credential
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
pub(crate) mod constraints;
pub(crate) mod devel_packages;
pub(crate) mod forward_check;
pub(crate) mod maintenance;
pub(crate) mod merged_repo;
pub(crate) mod meta;
pub(crate) mod notifications;
pub(crate) mod payload;
pub(crate) mod prjconf;
pub(crate) mod project_health;
pub(crate) mod rebuild;
pub(crate) mod remote;
pub(crate) mod request;
pub(crate) mod services;
pub(crate) mod sle;
pub(crate) mod staging;
#[cfg(test)]
pub(crate) mod test_support;
pub(crate) mod types;

pub(crate) use self::branch::BranchTargetProbe;
pub(crate) use self::branch::build_link_meta;
pub(crate) use self::branch::validate_fork_target_package;
pub use self::build::AddRepositoryOutcome;
pub use self::build::BinaryFile;
pub use self::build::BinaryVersion;
pub use self::build::BuildDep;
pub use self::build::BuildDisplay;
pub use self::build::BuildDisplayRow;
pub use self::build::BuildHistoryEntry;
pub use self::build::BuildInfo;
pub use self::build::BuildLogCoordinates;
pub use self::build::BuildLogQuery;
pub use self::build::BuildLogResult;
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
pub use self::build::VerdictReference;
pub use self::build::VerdictReferenceKind;
pub use self::build::VerdictScope;
pub(crate) use self::build::has_url_scheme;
pub use self::build::is_pending_code;
pub use self::build::package_show_url;
pub use self::build::parse_build_log_url;
pub(crate) use self::build::repository_element;
pub use self::build::results_across_instances;
pub(crate) use self::build::validate_repository_settings;
pub use self::build_summary::BuildLogSummary;
pub use self::build_summary::BuildLogVerdict;
pub use self::build_summary::UserGroupCheck;
pub use self::build_summary::summarize_build_log;
pub use self::client::ObsClient;
pub use self::common::FACTORY_PROJECT;
pub use self::common::OBS_API_BASE;
pub use self::common::SUPPORTED_PRODUCTS;
pub(crate) use self::common::action_tag_type;
pub(crate) use self::common::collection_has_duplicate_attr;
pub(crate) use self::common::collection_opening_tag;
pub(crate) use self::common::element_text;
pub(crate) use self::common::elements;
pub(crate) use self::common::filter_history;
pub(crate) use self::common::find_element_tag;
pub(crate) use self::common::is_production_obs_base;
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
pub(crate) use self::common::resolve_general_ref;
pub(crate) use self::common::single_element_text;
pub(crate) use self::common::sole_element;
pub use self::common::split_slash_segments;
pub(crate) use self::common::status_data;
pub(crate) use self::common::strip_xml_comments;
pub(crate) use self::common::tag_attr;
pub(crate) use self::common::tag_attr_names;
pub(crate) use self::common::tag_has_duplicate_attr;
pub use self::common::valid_attribute_name;
pub(crate) use self::common::valid_entity_refs;
pub use self::common::valid_obs_filename;
pub use self::common::valid_obs_filename_for_delete;
pub(crate) use self::common::validate_base;
pub use self::constraints::BuildConstraints;
pub use self::constraints::ConstraintBlock;
pub use self::constraints::ConstraintConditions;
pub use self::constraints::ConstraintSize;
pub use self::constraints::ConstraintSizeUnit;
pub use self::constraints::CpuFlagConstraint;
pub use self::constraints::HardwareConstraints;
pub use self::constraints::LinuxConstraints;
pub use self::forward_check::ForwardCheckResult;
pub use self::forward_check::ForwardCheckVerdict;
pub use self::merged_repo::CandidateRepoCell;
pub use self::merged_repo::MergedRepoCell;
pub use self::merged_repo::RepoBinary;
pub use self::merged_repo::RepoCellMapping;
pub use self::merged_repo::RepoFile;
pub use self::merged_repo::RepoSnapshot;
pub use self::merged_repo::RepoSnapshotChecksum;
pub use self::merged_repo::RepoSnapshotIdentity;
pub use self::merged_repo::RepoSnapshotSource;
pub use self::merged_repo::RepoSource;
pub(crate) use self::meta::validate_maintainer_change;
pub(crate) use self::meta::validate_meta_devel_package;
pub(crate) use self::meta::validate_meta_devel_project;
pub use self::meta::validate_meta_file_grantees;
pub(crate) use self::meta::validate_meta_scmsync;
pub(crate) use self::meta::validate_meta_url;
pub(crate) use self::meta::validate_repository_entry;
pub use self::meta::validate_role;
pub use self::notifications::NOTIFICATION_KINDS;
pub use self::notifications::Notification;
pub use self::notifications::NotificationQuery;
pub use self::payload::AddRolePayload;
pub use self::payload::ChangeDevelPayload;
pub use self::payload::CreateRequestAction;
pub use self::payload::CreateRequestOutcome;
pub use self::payload::CreateRequestPayload;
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
pub use self::payload::SetBugownerPayload;
pub use self::payload::SourceLinkStatus;
pub use self::payload::SourceUpdate;
pub use self::payload::SrFiling;
pub use self::payload::{ForwardLine, ForwardedDescription, SrPayload};
pub use self::prjconf::PrjconfCleanResult;
pub use self::prjconf::PrjconfFinding;
pub use self::prjconf::PrjconfFindingKind;
pub use self::prjconf::PrjconfInjectResult;
pub use self::prjconf::PrjconfSetResult;
pub use self::prjconf::PrjconfSeverity;
pub use self::prjconf::PrjconfSkipped;
pub use self::prjconf::PrjconfValidation;
pub use self::prjconf::format_prjconf_report;
pub use self::prjconf::prjconf_finding_line;
pub use self::prjconf::prjconf_skipped_line;
pub use self::project_health::ProjectHealth;
pub use self::project_health::ProjectHealthQuery;
pub use self::project_health::ProjectHealthRow;
pub use self::rebuild::RebuildDecision;
pub use self::rebuild::RebuildPolicy;
pub use self::rebuild::RebuildReason;
pub use self::rebuild::RebuildSkipReason;
pub use self::rebuild::STUCK_LOG_MARKER;
pub use self::rebuild::rebuild_decision;
pub(crate) use self::remote::ExpandedPin;
pub(crate) use self::remote::LinkRef;
pub(crate) use self::remote::MAX_LINK_DEPTH;
pub(crate) use self::remote::expanded_files;
pub(crate) use self::remote::expanded_files_certainly_differ;
pub(crate) use self::remote::expanded_files_match;
pub(crate) use self::remote::expanded_files_uncertain;
pub(crate) use self::remote::is_md5;
pub(crate) use self::remote::parse_directory;
pub(crate) use self::remote::parse_directory_named;
pub(crate) use self::remote::parse_directory_rev;
pub(crate) use self::remote::parse_link;
pub(crate) use self::remote::parse_linkinfo;
pub use self::remote::parse_package_meta;
pub(crate) use self::remote::parse_package_names;
pub use self::remote::parse_project_meta;
pub(crate) use self::remote::parse_revision;
pub(crate) use self::remote::validate_equality_search_term;
pub(crate) use self::remote::validate_search_term;
pub use self::request::AcceptCleanup;
pub use self::request::AcceptCleanupOutcome;
pub use self::request::AcceptInfo;
pub use self::request::ActionStaleness;
pub use self::request::ApproveNewOutcome;
pub use self::request::CleanupStep;
pub use self::request::CommentAnchor;
pub use self::request::DiffFile;
pub use self::request::DiffPosition;
pub use self::request::ForwardActionResult;
pub use self::request::ForwardResult;
pub use self::request::IncomingRequests;
pub use self::request::Request;
pub use self::request::RequestAction;
pub use self::request::RequestActionDiff;
pub use self::request::RequestActionDiffEndpoint;
pub use self::request::RequestActionDiffFile;
pub use self::request::RequestActionDiffFileSide;
pub use self::request::RequestActionDiffIssue;
pub use self::request::RequestCheckoutSource;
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
pub use self::request::parse_comments;
pub use self::request::parse_request;
pub use self::request::parse_request_collection;
pub use self::request::request_checkout_sources;
pub(crate) use self::request::validate_request_id;
pub use self::services::ServiceDef;
pub use self::services::ServiceParam;
pub use self::services::ServiceTrigger;
pub use self::services::SkippedService;
pub use self::services::parse_service_defs;
pub use self::sle::SleMembership;
pub use self::sle::SleMembershipKind;
pub use self::sle::SleRoutingConfig;
pub use self::staging::BrokenPackage;
pub use self::staging::BuildingRepository;
pub use self::staging::ExcludedRequest;
pub use self::staging::FrozenLink;
pub use self::staging::MissingReview;
pub use self::staging::StagedRequest;
pub use self::staging::StagingCheck;
pub use self::staging::StagingLock;
pub use self::staging::StagingLockTarget;
pub use self::staging::StagingProject;
pub use self::staging::StagingReadOptions;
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
pub use self::types::GroupDefinition;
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
pub use self::types::PublishedBinary;
pub use self::types::PublishedBinarySearch;
pub use self::types::PublishedVersion;
pub use self::types::PublishedVersionSource;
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
pub use self::types::changelog_names_cve;
pub use crate::obs_name::is_plausible_devel_target;

#[cfg(test)]
mod tests {
    use crate::test_scan::*;
    use std::fs;
    use std::path::PathBuf;

    /// `obs` does not depend on `changelog`: no non-test line under
    /// `src/obs/` names `crate::changelog`, `super::changelog` or
    /// `geectl::changelog`, in any spelling — a plain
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
    /// line under `src/changelog/` names `crate::obs`, `super::obs`
    /// or `geectl::obs` for anything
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
}

#[cfg(test)]
mod gitea_pin_tests {
    use crate::test_scan::*;
    use std::fs;
    use std::path::PathBuf;

    /// `obs` does not depend on `gitea`: no non-test line under
    /// `src/obs/` names `crate::gitea`, `super::gitea` or
    /// `geectl::gitea`, in any spelling —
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
            for (index, line) in logical_lines(&text) {
                let in_test = test_ranges
                    .iter()
                    .any(|(start, end)| index >= *start && index <= *end);
                if !in_test && line_names_crate_gitea(&line) {
                    offenders.push(format!("{}:{}: {}", file.display(), index + 1, line.trim()));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "non-test lines under src/obs/ name crate::gitea:\n{}",
            offenders.join("\n")
        );
    }
}
