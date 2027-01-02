//! Remote CLI commands (`geectl remote ...`).
//!
//! The inspection surface for what the distribution holds: file
//! contents and downloads, listings, history, meta, search, ownership,
//! per-product versions, and diffs — plus the group's mutations, which edit a project's repository
//! list in its meta (`repo-add`, `repo-remove`), create, upload
//! to, delete, restore, aggregate, release, lock, unlock, and
//! add channels and containers to projects and packages, or
//! create an operation-scoped trigger token
//! (`create-token`). Each command is a thin wrapper over one `ObsClient`
//! operation: the flags mirror the library parameters, the JSON
//! payload carries the typed values, and the text renderer prints
//! the same values in a human-readable form. No XML reaches the user
//! anywhere.
//!
//! The command surface follows osc's read commands where they exist
//! (`cat`, `ls`, `log`, `meta`, `search`, `maintainer`, `whois`,
//! `develproject`), with the deliberate deviations listed in the CLI
//! swaps table (see `docs/cli-swaps.md`): one
//! command per library operation instead of osc's overloaded commands,
//! explicit project/package arguments everywhere (no working-copy
//! context) — except `devel-project`, whose target project is an
//! option (`--target-project`, default Factory) rather than a
//! positional — and one flag name per concept.
//!
//! Two diffs differ from osc by mechanism, not just by name. osc
//! `rdiff` is a server-side diff; geectl's `revision-patch` and
//! `project-diff` are computed client-side from per-file reads (the
//! library lists and cats the files itself), so a large `project-diff`
//! issues many requests, and a differing binary file is listed
//! (`binary: true`, with its md5 and size) instead of a diff.
//! osc `rdiff`'s two-package form is `diff-packages` here, also
//! computed client-side from per-file reads.
//!
//! Coordinate header (design rule 1):
//! every text rendering opens with one header line echoing the query
//! coordinates — the required positionals, in the order project,
//! package (`project: p package: k`), or the command's own coordinate
//! where the query has no project (`term:`, `login:`, `binary:`).
//! Tables stay as designed; the header is the only addition. Two
//! commands are content commands and stay verbatim (design rule 4):
//! `cat` (the file itself) and the diffs (`revision-patch`,
//! `project-diff`, `diff-packages`) — a synthetic empty line (`no changes …`,
//! `no packages`) still carries the header. Three single-object
//! renders need no separate header because their first line already
//! is the coordinate: `project-meta` (`name:`), `package-meta`
//! (`name:` + `project:`) and `whois` (`login:`). `list-projects`
//! carries no header either: the query names no project, package,
//! or term to echo, so the table is the whole rendering.
//! `list-staging-projects` echoes the workflow project (`project:`);
//! `staging-project` echoes the workflow project and the staging
//! name (`project:` + `staging:`). `search-projects-by-person`
//! echoes the login (`login:`); `count-scmsync-projects` echoes the
//! URL prefix (`url-prefix:`). `create-token` echoes the operation
//! (`operation:`), plus the project and package when the token is
//! scoped (`project:` + `package:`). `versions` echoes the package
//! (`package:`); `published-version` echoes the project, the
//! repository and the package (`project:` + `repository:` +
//! `package:`).
//!
//! The group's mutations follow the
//! CLI-wide rule: dry-run by default, the global `--live` performs
//! them, and the text opens with the coordinate header, then
//! `dry_run:`, then the result line and the plan.
//!
//! Documented omissions (not gaps): `list-files` text
//! carries no md5 (a verification value, not an identifier);
//! `package-log` text carries no comment or srcmd5 (long free text
//! and a verification value); search tables carry no description
//! (long free text — titles stay); `revision-patch`,
//! `project-diff`, and `diff-packages` diffs are the server text
//! itself, not re-rendered. `create-project` and `create-package`
//! text carries no description (long free text); `create-token`
//! text carries no description either (free text — the dry-run plan
//! names it); `delete-project`
//! text carries no comment (a message, not an identifier);
//! `delete-package` text carries no message (long free text — the
//! dry-run plan names a truncated message); `create-package` text
//! carries no `force` (a boolean; the dry-run plan names it when
//! set). `lock` and `unlock` text carry no message either (a
//! message, not an identifier — the dry-run plan names a
//! truncated message).
//! The JSON payload remains the complete record in every case.

use crate::auth::{
    Credentials, EnvGiteaAuth, FileReader, OBS_BEARER_USERNAME_GUIDANCE, OBS_CREDENTIALS_HINT,
    SCM_TOKEN_FILE_VAR, SCM_TOKEN_VAR, SecretValue, VarLookup, dispatch_for_call,
    read_secret_file_production, resolve_scm_token, snapshot_env,
};
use crate::branch_marker::validate_git_branch_name;
use crate::cli_gitea;
use crate::config;
use crate::debug::{Debug, flatten_one_line, strip_terminal_controls_marked};
use crate::error::{ErrorKind, GeectlError};
use crate::git_runner::{git_error, run_git};
use crate::gitea::{
    GITEA_TEAM_DESCRIPTION_MAX_LEN, GiteaAccess, GiteaAccessMode, GiteaClient, GiteaTeam,
    RepoCreateOptions, ScmsyncRef, ScmsyncUrl, TeamCreateOptions, convert_scmsync_url,
    looks_like_full_commit_sha, parse_scmsync_url, scmsync_ref, validate_gitea_name,
    validate_gitea_team_name, validate_scmsync_base,
};
use crate::http::{HttpClient, Timeout, UreqClient};
use crate::obs::common::{
    parse_obsinfo_commit, parse_obsinfo_project_scmsync, parse_obsinfo_revision,
    parse_obsinfo_tracking_branch, validate_project_package,
};
use crate::obs::maintenance::refuse_devel_project_target;
use crate::obs::remote::{
    add_channels_option_suffix, aggregate_option_suffix, assert_obs_revision, release_option_suffix,
};
use crate::obs::{
    AddChannelsOptions, AddContainersOptions, AddRepositoryOutcome, AggregateOptions,
    BrokenPackage, BuildFlag, BuildingRepository, CreatePackageOptions, CreateTokenOptions,
    CreatedToken, DeletePackageOptions, DeleteProjectOptions, DevelGuardBypass, DevelRecord,
    DirectoryListing, DownloadMaster, DryRun, ExcludedRequest, ExpandedLink, FACTORY_PROJECT,
    FilePatch, FilePatchStatus, GroupDefinition, HistoryEntry, MissingReview, NamedRole,
    Notification, NotificationQuery, ObsClient, Owner, PackageDiff, PackageDiffStatus,
    PackageMatch, PackageMeta, Person, ProductVersion, ProjectMatch, ProjectMeta, PublishedVersion,
    ReleaseOptions, ReleaseTarget, Repository, RepositoryDownload, RevisionPatch, RevisionRange,
    RevisionSpec, RoleGrant, ScmsyncProjectList, SleMembership, SleMembershipKind, SourceFile,
    StagedRequest, StagingCheck, StagingLock, StagingLockTarget, StagingProject,
    StagingReadOptions, TokenEntry, TokenOperation, parse_package_meta, parse_project_meta,
    validate_maintainer_change, validate_meta_devel_package, validate_meta_devel_project,
    validate_meta_file_grantees, validate_meta_scmsync, validate_meta_url, validate_role,
};
use crate::obs_name::{RoleKind, valid_obs_login, valid_obs_name, valid_role_name};
use crate::output::CommandOutput;
use crate::plan::{
    dry_run_skip_result_line, dry_run_would_change, mutation_result, plan_bypass_suffix,
    truncate_plan_text,
};
use crate::table::{render_table, with_header};
use crate::url::normalize_authority;
use crate::working_copy::{
    GiteaAuth, check_file_names, commit_identity, download_verified, git_with_identity, token_env,
};
use crate::xml::xml_attr_blank;
use crate::xml::xml_content_blank;
use clap::Subcommand;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The `remote` command group: inspection of the OBS source tree,
/// and the mutations that change it.
#[derive(Debug, Subcommand)]
pub enum RemoteCommand {
    /// Print a source file to standard output. Text only: a
    /// generic file with invalid UTF-8 refuses with the typed
    /// undecodable-content error naming the file instead of
    /// printing bytes; a `.changes` file transcodes legacy
    /// bytes and a `.spec` file reads lossy.
    Cat {
        /// The project the package lives in.
        project: String,
        /// The package the file lives in.
        package: String,
        /// The file to print.
        file: String,
        /// Print the file as of this revision (default: latest):
        /// a revision number or a srcmd5 (the source checksum of a revision, as `remote package-log` reports it in JSON).
        #[arg(long)]
        rev: Option<String>,
    },
    /// Download a source file to a local path. The binary counterpart
    /// of `cat`: the library streams the file to disk instead of
    /// reading it as a UTF-8 string, so a binary file (a source
    /// tarball) downloads instead of failing the UTF-8 check, and a
    /// file larger than the transport's 100 MiB body cap downloads
    /// instead of failing. A read: `--live` is ignored, like `cat`.
    Download {
        /// The project the package lives in.
        project: String,
        /// The package the file lives in.
        package: String,
        /// The file to download.
        file: String,
        /// Download the file as of this revision (default: latest):
        /// a revision number or a srcmd5 (the source checksum of a revision, as `remote package-log` reports it in JSON).
        #[arg(long)]
        rev: Option<String>,
        /// Where to write the downloaded bytes.
        #[arg(long)]
        output: PathBuf,
    },
    /// List the files of a package.
    ListFiles {
        /// The project the package lives in.
        project: String,
        /// The package to list.
        package: String,
        /// List the files as of this revision (default: latest):
        /// a revision number or a srcmd5 (the source checksum of a revision, as `remote package-log` reports it in JSON).
        #[arg(long)]
        rev: Option<String>,
        /// Include files from deleted revisions in the listing: the
        /// files of a deleted package, for asking whether a project
        /// ever held it. Requires OBS credentials: the deleted
        /// listing reads the authenticated source route.
        #[arg(long, conflicts_with = "expand")]
        include_deleted: bool,
        /// List the expanded files: a link package lists as its
        /// resolved files instead of its `_link` entry. The JSON
        /// `srcmd5` is the final expanded revision,
        /// `link_lsrcmd5` the unexpanded revision the expansion
        /// was computed from, and `link_xsrcmd5` the link-stage
        /// identity the link expansion produced (not the final
        /// identity when a service also expands). On the plain
        /// listing `srcmd5` is the unexpanded revision and
        /// `link_xsrcmd5` names the link expansion as of that
        /// read. For a service expansion, `service_xsrcmd5`,
        /// when present, names the final service output to
        /// compare with the expanded listing's `srcmd5`: on a
        /// service-only source `link_xsrcmd5` is absent and the
        /// plain `srcmd5` is unexpanded, so that comparison is
        /// the service pairing. The `service_code`,
        /// `service_lsrcmd5`, `service_xsrcmd5`, and
        /// `service_error` fields are null without
        /// `<serviceinfo>`. A link that did not resolve fails
        /// the read; the plain listing keeps its `link_error`
        /// for diagnostics.
        /// An authenticated read, like the plain listing.
        #[arg(long, conflicts_with = "include_deleted")]
        expand: bool,
    },
    /// List the packages of a project. An authenticated read: a
    /// project that is not publicly visible lists as the
    /// credentials see it.
    ListPackages {
        /// The project to list.
        project: String,
    },
    /// List the top-level projects on the instance.
    ListProjects,
    /// List the staging projects of a workflow project.
    ListStagingProjects {
        /// The workflow project the staging projects belong to.
        project: String,
        /// Leave out the staged, untracked, and obsolete request
        /// lists and the missing reviews.
        #[arg(long)]
        no_requests: bool,
        /// Leave out the overall state, building repositories,
        /// broken packages, and checks of each staging project.
        #[arg(long)]
        no_status: bool,
    },
    /// Show one staging project of a workflow project.
    StagingProject {
        /// The workflow project the staging project belongs to.
        project: String,
        /// The staging project name.
        name: String,
        /// Leave out the staged, untracked, and obsolete request
        /// lists and the missing reviews.
        #[arg(long)]
        no_requests: bool,
        /// Leave out the overall state, building repositories,
        /// broken packages, and checks of the staging project.
        #[arg(long)]
        no_status: bool,
    },
    /// List the requests excluded from a workflow project's
    /// staging backlog, with the recorded reasons.
    ListExcludedRequests {
        /// The workflow project the exclusions belong to.
        project: String,
    },
    /// Exclude a request from a workflow project's staging
    /// backlog. A mutation: dry-run is the default (only the
    /// plan is printed); `--live` performs the write. The
    /// description is required and recorded with the exclusion.
    ExcludeRequest {
        /// The workflow project whose backlog excludes it.
        project: String,
        /// The request number to exclude.
        request: u64,
        /// Why the request is excluded, recorded with it.
        #[arg(long)]
        description: String,
    },
    /// Return an excluded request to a workflow project's
    /// staging backlog. A mutation: dry-run is the default;
    /// `--live` performs the write.
    UnexcludeRequest {
        /// The workflow project whose backlog it returns to.
        project: String,
        /// The request number to unexclude.
        request: u64,
    },
    /// Stage a request into a staging project. A mutation:
    /// dry-run is the default; `--live` performs the write.
    /// `--remove-exclusion` also lifts a backlog exclusion on
    /// the request in the same call.
    StageRequest {
        /// The workflow project the staging belongs to.
        project: String,
        /// The staging project name.
        staging: String,
        /// The request number to stage.
        request: u64,
        /// Also remove the request's backlog exclusion.
        #[arg(long)]
        remove_exclusion: bool,
    },
    /// Remove a request from a staging project, returning it
    /// to the backlog. A mutation: dry-run is the default;
    /// `--live` performs the write.
    UnstageRequest {
        /// The workflow project the staging belongs to.
        project: String,
        /// The staging project name.
        staging: String,
        /// The request number to remove.
        request: u64,
    },
    /// Queue the accept of a staging project into its workflow
    /// project; the server runs the accept as a background
    /// job. A mutation: dry-run is the default; `--live`
    /// performs the write. `--force` asks the server to accept
    /// past its own staging checks.
    AcceptStaging {
        /// The workflow project the staging lands in.
        project: String,
        /// The staging project name.
        staging: String,
        /// Accept past the server's staging checks.
        #[arg(long)]
        force: bool,
    },
    /// Register an existing project as a staging project of a
    /// workflow. A mutation: dry-run is the default; `--live`
    /// performs the write.
    RegisterStaging {
        /// The workflow project it registers with.
        project: String,
        /// The staging project name.
        staging: String,
    },

    /// Show the staging lock recorded on a workflow's staging
    /// container project: who holds it, why, and since when, or
    /// that no lock is recorded.
    StagingLock {
        /// The project carrying the lock attribute.
        project: String,
        /// The lock attribute's namespace.
        #[arg(long)]
        namespace: String,
    },
    /// Record a staging lock on a workflow's staging container
    /// project. A mutation: dry-run is the default; `--live`
    /// performs the write. Whether taking the lock is allowed
    /// is the caller's judgement, read with `staging-lock`
    /// first.
    SetStagingLock {
        /// The project carrying the lock attribute.
        project: String,
        /// The lock attribute's namespace.
        #[arg(long)]
        namespace: String,
        /// The login holding the lock.
        #[arg(long)]
        user: String,
        /// Why the lock is held.
        #[arg(long)]
        reason: String,
        /// When the lock was taken, UTC
        /// (`YYYY-MM-DDTHH:MM:SS.ffffff`); defaults to now.
        #[arg(long)]
        timestamp: Option<String>,
    },
    /// Clear the staging lock recorded on a workflow's staging
    /// container project. A mutation: dry-run is the default;
    /// `--live` performs the write.
    ClearStagingLock {
        /// The project carrying the lock attribute.
        project: String,
        /// The lock attribute's namespace.
        #[arg(long)]
        namespace: String,
    },
    /// Show the commit history of a package.
    PackageLog {
        /// The project the package lives in.
        project: String,
        /// The package to show the history of.
        package: String,
        /// Only entries in this revision range (`FROM:TO`, either side
        /// may be empty; a side is a revision number or a srcmd5 (the source checksum of a revision, as `remote package-log` reports it in JSON)).
        #[arg(long)]
        range: Option<String>,
        /// At most this many entries.
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Show the per-file diff of one revision against the previous one.
    /// Computed client-side from per-file reads (the library lists both
    /// revisions and cats each changed file); a file whose bytes are
    /// not valid UTF-8 is listed binary (`binary: true`, with its md5
    /// and size) instead of a diff.
    RevisionPatch {
        /// The project the package lives in.
        project: String,
        /// The package to diff.
        package: String,
        /// The revision whose changes to show.
        rev: u64,
    },
    /// Show a project's meta (title, description, persons, repositories).
    ProjectMeta {
        /// The project to show.
        project: String,
    },
    /// Set a project's meta, field by field or whole from a file. A
    /// mutation: dry-run is the default (only the plan is printed);
    /// `--live` performs the write. Field flags change only the
    /// given fields; the rest of the meta is kept as it is. Clear a
    /// field with `--from-file`: fields the file omits are cleared.
    ///
    /// `--from-file FILE` writes the given meta file as the whole
    /// meta instead: the file's kind, title, description, URL,
    /// scmsync, devel project, persons, groups, repositories, and
    /// maintenance replace what the server holds, and fields the
    /// file omits are cleared.
    /// The file is the typed JSON `remote project-meta` emits (an
    /// OBS XML `<project>` document stays accepted as a legacy
    /// format). The file's project name must match the project.
    /// Settings outside the typed meta (locks, publish and build
    /// flags) survive, as in the field-wise write. `--from-file`
    /// conflicts with every field and person flag.
    ///
    /// `--add-person LOGIN:ROLE` grants a role to a person;
    /// `--remove-person LOGIN` removes every role that login holds.
    /// Removal applies before addition, so the pair moves a person
    /// to a new role — except a maintainer grant to someone who is
    /// not being removed, which applies first so a handover in one
    /// call keeps a maintainer. Roles: maintainer, bugowner,
    /// reviewer, reader, downloader.
    ///
    /// The field-wise write is not atomic: the field write runs
    /// first, then each person change is a separate
    /// read-modify-write, so a failure part-way leaves the earlier
    /// changes applied, with no rollback. The `--from-file` write
    /// is a single `set_project_meta` call instead — one
    /// read-modify-write, one GET and at most one PUT when live —
    /// so a failure leaves either the old meta or the file's meta,
    /// never a half-written mix. A dry run reads the live meta,
    /// so a removal is validated there too: a login holding no
    /// role, and the last-maintainer refusal, fail in dry-run as
    /// they do with `--live`. A dry run validates only the
    /// repositories it changes, exactly as `--live` does.
    SetProjectMeta {
        /// The project whose meta is written.
        project: String,
        /// Write the given meta file as the whole meta instead of
        /// setting fields: the file is the typed JSON `remote
        /// project-meta` emits (an OBS XML `<project>` document
        /// stays accepted as a legacy format) whose name matches
        /// the project. Conflicts with every field and person flag.
        #[arg(long, conflicts_with_all = ["title", "description", "url", "scmsync", "devel_project", "kind", "add_person", "remove_person"])]
        from_file: Option<PathBuf>,
        /// The new title.
        #[arg(long, conflicts_with = "from_file")]
        title: Option<String>,
        /// The new description.
        #[arg(long, conflicts_with = "from_file")]
        description: Option<String>,
        /// The new URL.
        #[arg(long, conflicts_with = "from_file")]
        url: Option<String>,
        /// The new scmsync URL.
        #[arg(long, conflicts_with = "from_file")]
        scmsync: Option<String>,
        /// The new devel project.
        #[arg(long, conflicts_with = "from_file")]
        devel_project: Option<String>,
        /// The new project kind: `standard`, `maintenance`,
        /// `maintenance_incident`, or `maintenance_release`. Marks
        /// the project a maintenance project (or a maintenance
        /// release target) — the kind the OBS server's maintenance
        /// check reads.
        #[arg(long, conflicts_with = "from_file")]
        kind: Option<String>,
        /// Grant a role to a person: `LOGIN:ROLE`, repeatable.
        #[arg(long, conflicts_with = "from_file")]
        add_person: Vec<String>,
        /// Remove a person: every role the login holds, repeatable.
        #[arg(long, conflicts_with = "from_file")]
        remove_person: Vec<String>,
    },
    /// Show a package's meta (title, description, persons, devel project).
    /// Reads the authenticated route.
    PackageMeta {
        /// The project the package lives in.
        project: String,
        /// The package to show.
        package: String,
    },
    /// Show whether a package is git-backed and, when it is, the
    /// scmsync URL it syncs from with the repo and branch it
    /// tracks. The meta's `<scmsync>` when present, else the
    /// `_scmsync.obsinfo` URL — so a package whose meta carries
    /// no `<scmsync>` can still report as git-backed. No scmsync
    /// anywhere is `git_backed: false`, not an error: the caller
    /// routes to OBS. Reads the authenticated route; credentials
    /// are required.
    PackageScmsync {
        /// The project the package lives in.
        project: String,
        /// The package to show.
        package: String,
    },
    /// Set a package's meta, field by field or whole from a file. A
    /// mutation: dry-run is the default (only the plan is printed);
    /// `--live` performs the write. Field flags change only the
    /// given fields; the rest of the meta is kept as it is. Clear a
    /// field with `--from-file`: fields the file omits are cleared.
    ///
    /// `--from-file FILE` writes the given meta file as the whole
    /// meta instead: the file's title, description, URL, scmsync,
    /// release name, devel project and package, persons, groups, and
    /// build flags replace what the server holds, and fields the file
    /// omits are cleared. The file is the typed JSON `remote package-meta`
    /// emits (an OBS XML `<package>` document stays accepted as a
    /// legacy format). The file's package name and project must
    /// match the package. Settings outside the typed meta survive,
    /// as in the field-wise write. `--from-file` conflicts with
    /// every field and person flag.
    ///
    /// `--add-person LOGIN:ROLE` grants a role to a person;
    /// `--remove-person LOGIN` removes every role that login holds.
    /// Removal applies before addition, so the pair moves a person
    /// to a new role. There is no last-maintainer refusal on a
    /// package: the project maintainers still cover it. Roles:
    /// maintainer, bugowner, reviewer, reader, downloader.
    ///
    /// The field-wise write is not atomic: the field write runs
    /// first, then each person change is a separate
    /// read-modify-write, so a failure part-way leaves the earlier
    /// changes applied, with no rollback. The `--from-file` write
    /// is a single `set_package_meta` call instead — one
    /// read-modify-write, one GET and at most one PUT when live —
    /// so a failure leaves either the old meta or the file's meta,
    /// never a half-written mix. A dry run reads the live meta,
    /// so a removal is validated there too: a login holding no
    /// role fails in dry-run as it does with `--live`.
    SetPackageMeta {
        /// The project the package lives in.
        project: String,
        /// The package whose meta is written.
        package: String,
        /// Write the given meta file as the whole meta instead of
        /// setting fields: the file is the typed JSON `remote
        /// package-meta` emits (an OBS XML `<package>` document
        /// stays accepted as a legacy format) whose name and
        /// project match the package. Conflicts with every field
        /// and person flag.
        #[arg(long, conflicts_with_all = ["title", "description", "url", "scmsync", "releasename", "devel_project", "devel_package", "add_person", "remove_person"])]
        from_file: Option<PathBuf>,
        /// The new title.
        #[arg(long, conflicts_with = "from_file")]
        title: Option<String>,
        /// The new description.
        #[arg(long, conflicts_with = "from_file")]
        description: Option<String>,
        /// The new URL.
        #[arg(long, conflicts_with = "from_file")]
        url: Option<String>,
        /// The new scmsync URL.
        #[arg(long, conflicts_with = "from_file")]
        scmsync: Option<String>,
        /// The new release name.
        #[arg(long, conflicts_with = "from_file")]
        releasename: Option<String>,
        /// The new devel project.
        #[arg(long, conflicts_with = "from_file")]
        devel_project: Option<String>,
        /// The new devel package. Needs `--devel-project` unless the
        /// package already has a devel project.
        #[arg(long, conflicts_with = "from_file")]
        devel_package: Option<String>,
        /// Grant a role to a person: `LOGIN:ROLE`, repeatable.
        #[arg(long, conflicts_with = "from_file")]
        add_person: Vec<String>,
        /// Remove a person: every role the login holds, repeatable.
        #[arg(long, conflicts_with = "from_file")]
        remove_person: Vec<String>,
        /// Bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`): write the meta into
        /// the package's devel project directly. Without it, an
        /// opted-in guard refuses the write.
        #[arg(long)]
        force: bool,
    },
    /// Update a package's meta from its spec file. A mutation:
    /// dry-run is the default (only the plan is printed); `--live`
    /// performs the update. The spec file is found by listing the
    /// package files when exactly one `*.spec` exists; otherwise
    /// name it with `--spec`. A dry run reads the spec and the live
    /// meta, and plans the update only when the spec fields would
    /// change something; a meta that already matches the spec plans
    /// as a skip.
    UpdatePackageMetaFromSpec {
        /// The project the package lives in.
        project: String,
        /// The package whose meta is updated.
        package: String,
        /// The spec file to read the meta from.
        #[arg(long)]
        spec: Option<String>,
        /// Bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`): update the meta
        /// into the package's devel project directly. Without
        /// it, an opted-in guard refuses the update.
        #[arg(long)]
        force: bool,
    },
    /// Convert an existing OBS package to a git-backed (Gitea)
    /// package: create the Gitea repo, push the package's source
    /// to it, and wire the package to sync from it (scmsync), so
    /// the package becomes git-backed. The OBS source stays the
    /// sync target (OBS keeps the files, synced from Gitea) — a
    /// conversion to git-backed, not a move off OBS. A mutation:
    /// dry-run is the default (only the plan is printed); `--live`
    /// performs the conversion. Refuses when the package is
    /// already git-backed or linked.
    ConvertToGitea {
        /// The project the package lives in.
        project: String,
        /// The package to convert.
        package: String,
        /// The Gitea repository name; the package name when unset.
        /// Created under the token owner's account, or in the
        /// named org with `--org`.
        #[arg(long)]
        repo: Option<String>,
        /// Create the repository in this organization instead of
        /// under the token owner's account. An org repo has more
        /// than one owner who can unblock it; a repo under one
        /// account has a single owner, so the org form is the valid
        /// one for shared devel git source. The conversion copies
        /// the package's OBS maintainers into a team in the org
        /// with write access to the repo; pass --force to confirm
        /// the grant. A same-named team is reused only when it grants
        /// exactly write on the repo code, and no read, admin or owner
        /// grant on any other permission unit, with no members outside
        /// the package's maintainers.
        #[arg(long)]
        org: Option<String>,
        /// The branch the source lands on; `main` when unset. The
        /// repo is created with this default branch, and the
        /// package tracks it.
        #[arg(long)]
        branch: Option<String>,
        /// A short description for the new repository.
        #[arg(long)]
        description: Option<String>,
        /// Create a private repository; public by default.
        #[arg(long)]
        private: bool,
        /// The Gitea instance alias for the repo and the push; the
        /// configured default when unset.
        #[arg(long)]
        gitea_instance: Option<String>,
        /// The base URL the OBS backend fetches the scmsync repo
        /// from; the clone URL's base when unset. Set it when the
        /// backend reaches Gitea by another name than the clone
        /// URL carries: a test instance wires the Gitea container
        /// by name (`http://geectl-gitea-live:3000`) while the
        /// clone URL names loopback, which the backend container
        /// cannot fetch.
        #[arg(long)]
        scmsync_base: Option<String>,
        /// Bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`) for the scmsync meta
        /// write. Without it, an opted-in guard refuses the
        /// conversion of a package living in its devel project.
        /// It also confirms the org team grant for `--org`
        /// conversions.
        #[arg(long)]
        force: bool,
    },
    /// Search packages by name. Substring matches on name, title, and
    /// description by default; `--exact` keeps only exact-name matches
    /// (the filter runs client-side). With `--devel-project`, only packages developed
    /// in that project; without a term, every package the devel
    /// project develops.
    SearchPackages {
        /// The search term; required unless `--devel-project` is given.
        #[arg(required_unless_present = "devel_project")]
        term: Option<String>,
        /// Only show packages whose name is exactly the term.
        #[arg(long, requires = "term")]
        exact: bool,
        /// Only show packages developed in this project.
        #[arg(long)]
        devel_project: Option<String>,
    },
    /// List the packages a devel project develops.
    ///
    /// Only the packages Factory attributes to the project: a
    /// project's own listing also holds aggregates, links, and
    /// packages another project develops, so sweeping that list
    /// submits to the wrong project.
    DevelPackages {
        /// The devel project to list the Factory packages of.
        devel_project: String,
    },
    /// Search projects by name. Substring matches on name, title, and
    /// description by default; `--exact` keeps only exact-name matches
    /// (the filter runs client-side).
    SearchProjects {
        /// The search term.
        term: String,
        /// Only show projects whose name is exactly the term.
        #[arg(long)]
        exact: bool,
    },
    /// Search projects by a person's login: every project whose meta
    /// names the login in a role.
    SearchProjectsByPerson {
        /// The login to search projects for.
        userid: String,
    },
    /// Search packages by a person's login: every package whose meta
    /// names the login in a role.
    SearchPackagesByPerson {
        /// The login to search packages for.
        userid: String,
    },
    /// Count the projects syncing from a git URL prefix.
    CountScmsyncProjects {
        /// The git URL prefix to count projects for.
        url_prefix: String,
    },
    /// List the projects syncing from a git URL prefix.
    ListScmsyncProjects {
        /// The git URL prefix to list projects for.
        url_prefix: String,
        /// At most this many projects (default 100).
        #[arg(long)]
        limit: Option<u32>,
        /// Skip this many matching projects (default 0).
        #[arg(long)]
        offset: Option<u32>,
    },
    /// Show the owners of a package (project/package scope).
    Owners {
        /// The project the package lives in.
        project: String,
        /// The package to show the owners of.
        package: String,
        /// Show each person as `login (realname <email>)`.
        #[arg(long)]
        verbose: bool,
    },
    /// Show the owners of a binary package.
    OwnersForBinary {
        /// The binary package name.
        binary: String,
        /// Show each person as `login (realname <email>)`.
        #[arg(long)]
        verbose: bool,
    },
    /// Show the owners of a package by name alone, in the owner root projects.
    OwnersForPackage {
        /// The package name.
        package: String,
        /// Show each person as `login (realname <email>)`.
        #[arg(long)]
        verbose: bool,
    },
    /// Show the maintainers of a package.
    Maintainers {
        /// The project the package lives in.
        project: String,
        /// The package to show the maintainers of.
        package: String,
    },
    /// Show the maintainers of a project: the owner search for
    /// the project alone, filtered to role `maintainer`. No package
    /// is named, so no package entry is in the list: a name here
    /// maintains the project or an ancestor project, and a name
    /// only in `maintainers` maintains the package itself.
    ProjectMaintainers {
        /// The project to show the maintainers of.
        project: String,
    },
    /// Show the maintainers of a package from both indexes at
    /// once: the OBS owners filtered to role `maintainer`, and the
    /// git `_maintainership.json` entry for the package in the repo
    /// holding the package's maintainership: the project repo when
    /// the project syncs from one repo, else the package's own repo;
    /// read from the repo's default branch, like `gitea maintainers`.
    /// The two sources are disjoint, so neither alone answers who
    /// maintains the package: a git-backed package has a bare OBS
    /// meta, and an OBS-native
    /// package has no git file. Each row names the indexes it came
    /// from; an OBS row that comes from the project fallback is
    /// flagged as project scope, not package scope. A package with
    /// no scmsync URL has no git side; a repo without the file, or
    /// a file without an entry for the package, contributes
    /// nothing. Needs OBS credentials; a scmsync-backed package
    /// also needs a Gitea token for the repo's host.
    MaintainersUnion {
        /// The project the package lives in.
        project: String,
        /// The package to show the maintainers of.
        package: String,
    },
    /// Grant a role directly on a project, or on a package when
    /// one is named: the direct counterpart of
    /// `request file-add-role`, which asks for the grant instead.
    /// A mutation: dry-run is the default (only the plan is
    /// printed, from the live meta); `--live` performs the
    /// grant. Granting a role already held writes nothing.
    /// Roles: maintainer (the default), bugowner, reviewer,
    /// reader, downloader.
    MaintainerAdd {
        /// The project the role is granted on.
        project: String,
        /// The package the role is granted on; omit for a
        /// project-level grant.
        package: Option<String>,
        /// The person granted the role.
        #[arg(long, conflicts_with = "group", required_unless_present = "group")]
        person: Option<String>,
        /// The group granted the role.
        #[arg(long, conflicts_with = "person", required_unless_present = "person")]
        group: Option<String>,
        /// The role granted.
        #[arg(long, default_value = "maintainer")]
        role: String,
        /// Bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`) for a package grant.
        /// Without it, an opted-in guard refuses a devel-project
        /// target.
        #[arg(long)]
        bypass_devel_guard: bool,
    },
    /// Remove a role directly from a project, or from a package
    /// when one is named. A mutation: dry-run is the default
    /// (only the plan is printed, from the live meta); `--live`
    /// performs the removal and also needs `--force`: removing
    /// access is destructive. A role not held is an error, never
    /// a silent no-op, and removing the last project maintainer
    /// is refused even with `--force`.
    MaintainerDelete {
        /// The project the role is removed from.
        project: String,
        /// The package the role is removed from; omit for a
        /// project-level removal.
        package: Option<String>,
        /// The person the role is removed from.
        #[arg(long, conflicts_with = "group", required_unless_present = "group")]
        person: Option<String>,
        /// The group the role is removed from.
        #[arg(long, conflicts_with = "person", required_unless_present = "person")]
        group: Option<String>,
        /// The role removed.
        #[arg(long, default_value = "maintainer")]
        role: String,
        /// Confirm the removal: removing access is destructive.
        #[arg(long)]
        force: bool,
        /// Bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`) for a package removal.
        /// Without it, an opted-in guard refuses a devel-project
        /// target. Separate from `--force`, which confirms the
        /// removal itself.
        #[arg(long)]
        bypass_devel_guard: bool,
    },
    /// Set the bugowner of a project, or of a package when one
    /// is named, replacing every bugowner entry with the one
    /// person or group named. A mutation: dry-run is the
    /// default (only the plan is printed, from the live meta);
    /// `--live` performs the write. Replacing bugowners other
    /// than the one named also needs `--force`; setting the
    /// bugowner already held, or one where none is held, needs
    /// no force.
    SetBugowner {
        /// The project whose bugowner is set.
        project: String,
        /// The package whose bugowner is set; omit for the
        /// project bugowner.
        package: Option<String>,
        /// The person set as bugowner.
        #[arg(long, conflicts_with = "group", required_unless_present = "group")]
        person: Option<String>,
        /// The group set as bugowner.
        #[arg(long, conflicts_with = "person", required_unless_present = "person")]
        group: Option<String>,
        /// Confirm replacing the other bugowners: removing
        /// access is destructive.
        #[arg(long)]
        force: bool,
        /// Bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`) for a package
        /// bugowner. Without it, an opted-in guard refuses a
        /// devel-project target. Separate from `--force`, which
        /// confirms the replacement itself.
        #[arg(long)]
        bypass_devel_guard: bool,
    },
    /// Show a user's full name, email, and account state.
    /// Without a login, the authenticated user; any login is
    /// accepted. `whoami` is an alias: with no login, the same
    /// identity read as `gitea whoami`.
    #[command(visible_alias = "whoami")]
    Whois {
        /// The login name to look up; without one, the
        /// authenticated user.
        login: Option<String>,
    },
    /// List the members of a group: the logins of its members,
    /// in server order. The membership read a consumer uses to
    /// prove the acting identity holds a group-asked review.
    GroupMembers {
        /// The group to list the members of.
        group: String,
    },
    /// List the authenticated user's OBS notifications, newest
    /// first: the queue behind the web UI's notification count.
    /// Unread by default; read-only, nothing is marked read.
    Notifications {
        /// Only this kind: all, comments, requests,
        /// incoming_requests, outgoing_requests,
        /// relationships_created, relationships_deleted,
        /// build_failures, reports, reviews, workflow_runs,
        /// appealed_decisions, decisions, member_on_groups.
        #[arg(long)]
        kind: Option<String>,
        /// List read notifications instead of unread ones.
        #[arg(long)]
        read: bool,
        /// Only notifications for this project.
        #[arg(long)]
        project: Option<String>,
        /// Only notifications for this group.
        #[arg(long)]
        group: Option<String>,
    },
    /// Show the link target of a package, when it is a link.
    LinkTarget {
        /// The project the package lives in.
        project: String,
        /// The package to show the link target of.
        package: String,
    },
    /// Expand a link three ways against its baserev: the merged
    /// file listing OBS holds for the package. A branch link (a
    /// `<branch/>` patch and a baserev) merges as OBS does: a file
    /// the branch changed, added or removed against the target at
    /// baserev is the branch's; any other is the target's as it is
    /// now, or at the link's rev. A plain link overlays the
    /// package's own files on the target's. A package that is not
    /// a link lists its own files.
    ExpandLink {
        /// The project the package lives in.
        project: String,
        /// The package to expand.
        package: String,
        /// Expand the link as of this revision (default: latest):
        /// a revision number or a srcmd5 (the source checksum of a revision, as `remote package-log` reports it in JSON).
        #[arg(long)]
        rev: Option<String>,
    },
    /// Diff two projects, package by package. Computed client-side:
    /// the library lists both projects and reads every file of every
    /// differing package, so a large diff issues many requests; a
    /// differing binary file is listed (`binary: true`, with its md5
    /// and size) instead of a diff.
    ProjectDiff {
        /// The old project.
        old: String,
        /// The new project.
        new: String,
        /// Only include packages with these exact names (repeatable).
        #[arg(long)]
        include: Vec<String>,
        /// Exclude packages with these exact names (repeatable).
        #[arg(long)]
        exclude: Vec<String>,
        /// Annotate differing packages with their open submit requests.
        #[arg(long)]
        annotate_requests: bool,
    },
    /// Diff two packages, file by file. Computed client-side: the
    /// library diffs the two file lists and cats each changed file,
    /// so a differing binary file is listed (`binary: true`, with its
    /// md5 and size) instead of a diff.
    DiffPackages {
        /// The old project.
        old_project: String,
        /// The old package.
        old_package: String,
        /// The new project.
        new_project: String,
        /// The new package.
        new_package: String,
    },
    /// Show the devel project and devel package of a package,
    /// when it has one.
    DevelProject {
        /// The package to look up.
        package: String,
        /// The target project the package lives in (default:
        /// openSUSE:Factory).
        #[arg(long)]
        target_project: Option<String>,
    },
    /// Show the package's version in every still-supported product
    /// (Factory, Leap, SLE Backports, SLFO): the version matrix a
    /// CVE triage or an update decision reads before judging
    /// whether a fix has landed everywhere. A product that does not
    /// carry the package reports no version.
    Versions {
        /// The package to look up.
        package: String,
    },
    /// Show whether a package submitted to a target project
    /// would be declined as SLE-base or SLFO (the target's
    /// OSRT:Config routing): SLE-base packages submit through
    /// the SLE workflow to the SLE project, SLFO packages update
    /// through a Leap feature request. Meta (00*/_*) and
    /// patchinfo.* packages are never declined. A malformed or
    /// unreadable config is an error, never a not-sle verdict.
    SleMembership {
        /// The target project (for example openSUSE:Leap:16.0).
        project: String,
        /// The package to look up.
        package: String,
    },
    /// Show the version of a package published in a distribution
    /// repository (for example openSUSE:Tumbleweed `standard`), or
    /// no version when the repository carries no such binary: the
    /// read a caller polls while a dependent submission waits for
    /// a version to reach the snapshot. A download-on-demand
    /// repository answers from its repository metadata; a
    /// repository OBS publishes answers from the published-binary
    /// index.
    PublishedVersion {
        /// The project holding the repository.
        project: String,
        /// The repository name.
        repository: String,
        /// The package (binary) name to look up.
        package: String,
        /// The architecture to read (default: x86_64; a noarch
        /// binary counts for every architecture).
        #[arg(long)]
        arch: Option<String>,
    },
    /// Add a repository to a project. A mutation: dry-run is the
    /// default (only the plan is printed); `--live` performs the
    /// addition.
    RepoAdd {
        /// The project to add the repository to.
        project: String,
        /// The repository name.
        name: String,
        /// An architecture the repository builds for (repeatable;
        /// at least one is required).
        #[arg(long, required = true)]
        arch: Vec<String>,
        /// A rebuild source as `PROJECT/REPOSITORY` (repeatable; at
        /// least one is required).
        #[arg(long, required = true)]
        path: Vec<String>,
        /// Disable publishing for the added repository.
        #[arg(long)]
        disable_publish: bool,
    },
    /// Remove a repository from a project. A mutation: dry-run is
    /// the default (only the plan is printed); `--live` performs
    /// the removal. Removing a repository that is not there succeeds.
    RepoRemove {
        /// The project to remove the repository from.
        project: String,
        /// The repository name.
        name: String,
    },
    /// Disable a repository for one package's builds. A mutation:
    /// dry-run is the default (only the plan is printed); `--live`
    /// performs the disable. The repository stays in the project
    /// and every other package is unaffected: only the named
    /// package stops building in it. The repository must be one of
    /// the project's repositories. Disabling a repository that is
    /// already disabled for the package succeeds and reports no
    /// change. A dry run reads the live meta: it plans the disable
    /// only when the repository is not already disabled. The inverse
    /// is `repo-enable`.
    RepoDisable {
        /// The project the package lives in.
        project: String,
        /// The package to disable the repository for.
        package: String,
        /// The repository name.
        name: String,
        /// Bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`): write the meta into
        /// the package's devel project directly. Without it, an
        /// opted-in guard refuses the write.
        #[arg(long)]
        force: bool,
    },
    /// Re-enable a repository for one package's builds. A mutation:
    /// dry-run is the default (only the plan is printed); `--live`
    /// performs the re-enable. The repository-scoped disable for
    /// the package is removed, so the package builds in it again.
    /// Re-enabling a repository that is not disabled for the
    /// package succeeds and reports no change. A dry run reads
    /// the live meta: it plans the re-enable only when the
    /// repository is disabled. The inverse is `repo-disable`.
    RepoEnable {
        /// The project the package lives in.
        project: String,
        /// The package to re-enable the repository for.
        package: String,
        /// The repository name.
        name: String,
        /// Bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`): write the meta into
        /// the package's devel project directly. Without it, an
        /// opted-in guard refuses the write.
        #[arg(long)]
        force: bool,
    },
    /// Upload a file into a package. A mutation: dry-run is the
    /// default (only the plan is printed); `--live` performs the
    /// upload. The local file is read from `--from`; `--binary`
    /// uploads bytes instead of text.
    UploadFile {
        /// The project the package lives in.
        project: String,
        /// The package to upload into.
        package: String,
        /// The file name on the server.
        file: String,
        /// The local file to read the content from.
        #[arg(long)]
        from: PathBuf,
        /// Upload bytes instead of text: a binary file uploads
        /// instead of failing the UTF-8 check a text upload would hit.
        #[arg(long)]
        binary: bool,
        /// Bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`): upload into the
        /// package's devel project directly. Without it, an
        /// opted-in guard refuses the upload.
        #[arg(long)]
        force: bool,
    },
    /// Create a project. A mutation: dry-run is the default (only
    /// the plan is printed); `--live` performs the creation.
    CreateProject {
        /// The project to create.
        project: String,
        /// The project title.
        #[arg(long)]
        title: String,
        /// The project description.
        #[arg(long)]
        description: String,
    },
    /// Create a package. A mutation: dry-run is the default (only
    /// the plan is printed); `--live` performs the creation.
    /// Without `--scmsync` and `--force` the package is created
    /// directly; with either, the creation goes through the options
    /// form, which refuses an existing package unless `--force` is
    /// set and refuses a project managed in git.
    CreatePackage {
        /// The project to create the package in.
        project: String,
        /// The package to create.
        package: String,
        /// The package title.
        #[arg(long)]
        title: String,
        /// The package description.
        #[arg(long)]
        description: String,
        /// The git repository and branch the package syncs its
        /// sources from, as `url#branch`.
        #[arg(long)]
        scmsync: Option<String>,
        /// Overwrite the package when it already exists.
        #[arg(long)]
        force: bool,
    },
    /// Create or update a group. A mutation: dry-run is the
    /// default (only the plan is printed); `--live` performs
    /// the write. The write carries the whole group definition:
    /// the email, the members and the maintainers replace the
    /// server's wholesale, so an omitted email is cleared and
    /// an omitted list is emptied, never preserved.
    CreateGroup {
        /// The group title: the group's name.
        title: String,
        /// The group email; omit for no email.
        #[arg(long)]
        email: Option<String>,
        /// A member login (repeatable).
        #[arg(long = "member")]
        members: Vec<String>,
        /// A maintainer login (repeatable).
        #[arg(long = "maintainer")]
        maintainers: Vec<String>,
    },
    /// Create an operation-scoped trigger token for the
    /// authenticated user. A mutation: dry-run is the default (only
    /// the plan is printed); `--live` performs the creation. The
    /// secret prints once, at creation: store it now. Project and
    /// package go together: give both
    /// to scope the token to a package, or neither for a global
    /// token.
    CreateToken {
        /// The operation the token authorises: runservice, rebuild,
        /// release, or workflow.
        #[arg(long, value_enum)]
        operation: TokenOperation,
        /// The project of the package the token is scoped to.
        #[arg(long)]
        project: Option<String>,
        /// The package the token is scoped to.
        #[arg(long)]
        package: Option<String>,
        /// A description identifying the token, at most 64 characters.
        #[arg(long)]
        description: Option<String>,
        /// The SCM personal access token OBS uses to talk to the SCM
        /// on the user's behalf. Workflow tokens only. The flag wins
        /// over the environment; without it, `GEECTL_SCM_TOKEN` (or
        /// `GEECTL_SCM_TOKEN_FILE`, a file whose whole content is the
        /// token) supplies it, so the secret stays out of `ps` and
        /// shell history.
        #[arg(long)]
        scm_token: Option<SecretValue>,
    },
    /// List the authenticated user's operation-scoped tokens.
    /// A read, always live.
    ListTokens,
    /// Delete one of the authenticated user's operation-scoped
    /// tokens, by id. A mutation: dry-run is the default (only
    /// the plan is printed); `--live` performs the deletion.
    DeleteToken {
        /// The id of the token to delete.
        id: u64,
    },
    /// Delete a package. A mutation: dry-run is the default (only
    /// the plan is printed); `--live` performs the deletion.
    /// Without `--force` a package with open submit requests is
    /// refused. A package that is the devel package of another
    /// package is refused, with or without `--force`: move the
    /// devel link first with change_devel. With
    /// `GEECTL_GUARD_DEVEL_WRITES=1` a devel-project target is
    /// refused unless `--bypass-devel-guard` is passed.
    DeletePackage {
        /// The project the package lives in.
        project: String,
        /// The package to delete.
        package: String,
        /// Delete even when open submit requests involve the package.
        /// It does not bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`): pass
        /// `--bypass-devel-guard` for a devel-project target.
        #[arg(long)]
        force: bool,
        /// Bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`): delete a package in
        /// the package's devel project directly. Without it, an
        /// opted-in guard refuses the delete.
        #[arg(long)]
        bypass_devel_guard: bool,
        /// A message recorded on the delete.
        #[arg(long = "comment", alias = "message", value_name = "COMMENT")]
        message: Option<String>,
    },
    /// Delete a `_link` file from a package. A mutation: dry-run is
    /// the default (only the plan is printed); `--live` performs the
    /// deletion. The package keeps its files and meta, but stops
    /// tracking the source.
    DeleteLink {
        /// The project the package lives in.
        project: String,
        /// The package whose `_link` is deleted.
        package: String,
        /// Bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`): delete the link of a
        /// package in the package's devel project directly.
        /// Without it, an opted-in guard refuses the delete.
        #[arg(long)]
        force: bool,
    },
    /// Delete a file from a package. A mutation: dry-run is the
    /// default (only the plan is printed); `--live` performs the
    /// deletion. The general form of `delete-link`: deleting `_link`
    /// here issues the same delete as `delete-link`. Deleting a file
    /// that is already gone is refused by the server (NotFound). The
    /// server records the delete with the fixed comment
    /// `removed <file>`; there is no `--comment` option, unlike `delete-package` — the asymmetry is intentional.
    DeleteFile {
        /// The project the package lives in.
        project: String,
        /// The package the file lives in.
        package: String,
        /// The file to delete.
        file: String,
        /// Bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`): delete from the
        /// package's devel project directly. Without it, an
        /// opted-in guard refuses the delete.
        #[arg(long)]
        force: bool,
    },
    /// Delete a project. A mutation: dry-run is the default (only
    /// the plan is printed); `--live` performs the deletion.
    /// Without `--recursive` a project holding packages is refused.
    DeleteProject {
        /// The project to delete.
        project: String,
        /// Delete the project with all its packages.
        #[arg(long)]
        recursive: bool,
        /// Ignore other projects depending on this one.
        #[arg(long)]
        force: bool,
        /// A comment recorded on the delete.
        #[arg(long)]
        comment: Option<String>,
    },
    /// Restore a deleted package. A mutation: dry-run is the
    /// default (only the plan is printed); `--live` performs the
    /// restore.
    UndeletePackage {
        /// The project the package lives in.
        project: String,
        /// The package to restore.
        package: String,
        /// Bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`): restore into the
        /// package's devel project directly. Without it, an
        /// opted-in guard refuses the restore.
        #[arg(long)]
        force: bool,
    },
    /// Restore a deleted project. A mutation: dry-run is the
    /// default (only the plan is printed); `--live` performs the
    /// restore.
    UndeleteProject {
        /// The project to restore.
        project: String,
    },
    /// Aggregate a package's binaries into another package. A
    /// mutation: dry-run is the default (only the plan is printed);
    /// `--live` performs the aggregation. The target package is
    /// created from the source package's meta when it does not exist
    /// yet; an `_aggregate` file that already exists is refused.
    AggregatePackage {
        /// The project the source package lives in.
        source_project: String,
        /// The source package.
        source_package: String,
        /// The project the target package lives in.
        target_project: String,
        /// The target package.
        target_package: String,
        /// Map a source repository to a target repository, as
        /// `SOURCE=TARGET` (repeatable).
        #[arg(long)]
        repository_map: Vec<String>,
        /// Aggregate binaries only, not the sources.
        #[arg(long)]
        no_sources: bool,
        /// Disable publishing of the aggregate package.
        #[arg(long)]
        disable_publish: bool,
        /// Bypass the opt-in devel-project write guard
        /// (`GEECTL_GUARD_DEVEL_WRITES=1`): aggregate into the
        /// package's devel project directly. Without it, an
        /// opted-in guard refuses the aggregation.
        #[arg(long)]
        force: bool,
    },
    /// Release a package's sources and binaries. A mutation:
    /// dry-run is the default (only the plan is printed); `--live`
    /// performs the release. A release to a target project needs a
    /// repository and a target repository.
    ReleasePackage {
        /// The project the package lives in.
        project: String,
        /// The package to release.
        package: String,
        /// Release only binaries from this repository.
        #[arg(long)]
        repository: Option<String>,
        /// Release only binaries for this architecture.
        #[arg(long)]
        arch: Option<String>,
        /// Release only to this project.
        #[arg(long)]
        target_project: Option<String>,
        /// Release only to this repository in the target project.
        #[arg(long)]
        target_repository: Option<String>,
        /// Rename binaries during the release using this release tag.
        #[arg(long)]
        set_release: Option<String>,
        /// Run the release immediately instead of queueing it as a job.
        #[arg(long)]
        no_delay: bool,
    },
    /// Release a whole project's sources and binaries. A mutation:
    /// dry-run is the default (only the plan is printed); `--live`
    /// performs the release. A release to a target project needs a
    /// repository and a target repository.
    ReleaseProject {
        /// The project to release.
        project: String,
        /// Release only binaries from this repository.
        #[arg(long)]
        repository: Option<String>,
        /// Release only binaries for this architecture.
        #[arg(long)]
        arch: Option<String>,
        /// Release only to this project.
        #[arg(long)]
        target_project: Option<String>,
        /// Release only to this repository in the target project.
        #[arg(long)]
        target_repository: Option<String>,
        /// Rename binaries during the release using this release tag.
        #[arg(long)]
        set_release: Option<String>,
        /// Run the release immediately instead of queueing it as a job.
        #[arg(long)]
        no_delay: bool,
    },
    /// Lock a project or a package. A mutation: dry-run is the
    /// default (only the plan is printed); `--live` performs the
    /// lock. A project lock records the message on the lock; a
    /// package lock sends it but the server does not record it.
    Lock {
        /// The project to lock.
        project: String,
        /// The package to lock. Omit to lock the whole project.
        package: Option<String>,
        /// A message for the lock. A project lock records it; a
        /// package lock's message is not recorded — there is no
        /// package-scope lock command.
        #[arg(long = "comment", alias = "message", value_name = "COMMENT")]
        message: Option<String>,
    },
    /// Unlock a project or a package. A mutation: dry-run is the
    /// default (only the plan is printed); `--live` performs the
    /// unlock. The message is required: the server refuses an
    /// unlock without a comment.
    Unlock {
        /// The project to unlock.
        project: String,
        /// The package to unlock. Omit to unlock the whole project.
        package: Option<String>,
        /// A message recorded on the unlock.
        #[arg(long = "comment", alias = "message", value_name = "COMMENT")]
        message: String,
    },
    /// Add the channels defined for a project or a package. A
    /// mutation: dry-run is the default (only the plan is printed);
    /// `--live` performs the addition. A project or package with
    /// no channels defined is a no-op.
    AddChannels {
        /// The project to add channels to.
        project: String,
        /// The package to add channels to. Omit for the whole project.
        package: Option<String>,
        /// Enable all added channels including the ones disabled by
        /// default. Cannot combine with `--skip-disabled`.
        #[arg(long, conflicts_with = "skip_disabled")]
        enable_all: bool,
        /// Skip disabled channels: add the channel packages but not
        /// their repositories. Cannot combine with `--enable-all`.
        #[arg(long, conflicts_with = "enable_all")]
        skip_disabled: bool,
    },
    /// Add the maintained containers for a package. A mutation:
    /// dry-run is the default (only the plan is printed); `--live`
    /// performs the addition.
    AddContainers {
        /// The project the package lives in.
        project: String,
        /// The package to add containers for.
        package: String,
        /// Extend the package names with the container names.
        #[arg(long)]
        extend_package_names: bool,
    },
}

pub fn run_remote(
    command: RemoteCommand,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
    // The client builds once, before any arm validates or plans:
    // auth precedes validation, in both modes. Every arm of the
    // remote group touches OBS, so none builds its own. The
    // instances table is read once here for the arms that need it.
    let client = crate::cli_arms::obs_client_from(&http, debug, instance)?;
    let (_, _, instances) = crate::cli_arms::obs_endpoint(instance)?;
    match command {
        RemoteCommand::Cat {
            project,
            package,
            file,
            rev,
        } => {
            let rev = rev.as_deref().map(RevisionSpec::parse).transpose()?;
            let content = client.cat(&project, &package, &file, rev.clone())?;
            // Content commands render verbatim: the text IS the file.
            // The writer terminates the payload with a trailing newline
            // (an already-terminated payload is untouched — see
            // `terminated` in cli_dispatch.rs), so a file ending in a newline
            // gains no extra blank line.
            Ok(cat_result(&project, &package, &file, rev, content))
        }
        RemoteCommand::Download {
            project,
            package,
            file,
            rev,
            output,
        } => {
            let rev = rev.as_deref().map(RevisionSpec::parse).transpose()?;
            let bytes =
                client.download_source_to_file(&project, &package, &file, rev.as_ref(), &output)?;
            Ok(download_result(
                &project,
                &package,
                &file,
                rev.as_ref(),
                &output,
                bytes,
            ))
        }
        RemoteCommand::ListFiles {
            project,
            package,
            rev,
            include_deleted,
            expand,
        } => {
            let rev = rev.as_deref().map(RevisionSpec::parse).transpose()?;
            let listing = if expand {
                client.list_files_expanded(&project, &package, rev.as_ref())?
            } else {
                client.list_files(&project, &package, rev.as_ref(), include_deleted)?
            };
            let payload = list_files_payload(
                &project,
                &package,
                rev.as_ref(),
                include_deleted,
                expand,
                &listing,
            );
            Ok(CommandOutput::new(
                payload,
                render_list_files_text(&project, &package, &listing)?,
            ))
        }
        RemoteCommand::ListPackages { project } => {
            let packages = client.list_packages(&project)?;
            list_packages_result(&project, packages)
        }
        RemoteCommand::ListProjects => {
            let projects = client.list_projects()?;
            let payload = json!({
                "projects": projects,
            });
            Ok(CommandOutput::new(
                payload,
                render_project_names(&projects)?,
            ))
        }
        RemoteCommand::ListStagingProjects {
            project,
            no_requests,
            no_status,
        } => {
            let options = StagingReadOptions {
                requests: !no_requests,
                status: !no_status,
            };
            let projects = client.list_staging_projects(&project, options)?;
            let text = with_header(
                &format!("project: {project}"),
                render_staging_projects(&projects)?,
            );
            let payload = json!({
                "project": project,
                "projects": projects.iter().map(staging_project_json).collect::<Vec<_>>(),
            });
            Ok(CommandOutput::new(payload, text))
        }
        RemoteCommand::StagingProject {
            project,
            name,
            no_requests,
            no_status,
        } => {
            let options = StagingReadOptions {
                requests: !no_requests,
                status: !no_status,
            };
            let staging = client.staging_project(&project, &name, options)?;
            let text = with_header(
                &format!("project: {project} staging: {name}"),
                render_staging_projects(std::slice::from_ref(&staging))?,
            );
            let mut payload = staging_project_json(&staging);
            payload["project"] = json!(project);
            Ok(CommandOutput::new(payload, text))
        }
        RemoteCommand::ListExcludedRequests { project } => {
            let excluded = client.excluded_requests(&project)?;
            let text = with_header(
                &format!("project: {project}"),
                render_excluded_requests(&excluded)?,
            );
            let payload = json!({
                "project": project,
                "excluded_requests": excluded.iter().map(|request| json!({
                    "id": request.id,
                    "package": request.package,
                    "description": request.description,
                })).collect::<Vec<_>>(),
            });
            Ok(CommandOutput::new(payload, text))
        }
        RemoteCommand::ExcludeRequest {
            project,
            request,
            description,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.exclude_request(&project, request, &description, &dry_run)?;
            Ok(staging_mutation_result(
                json!({"project": project, "request": request, "description": description.trim()}),
                format!("project: {project} request: {request}"),
                format!("exclude request {request} from the {project} staging backlog"),
                format!("excluded request {request} from the {project} staging backlog"),
                &dry_run,
            ))
        }
        RemoteCommand::UnexcludeRequest { project, request } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.unexclude_request(&project, request, &dry_run)?;
            Ok(staging_mutation_result(
                json!({"project": project, "request": request}),
                format!("project: {project} request: {request}"),
                format!("return excluded request {request} to the {project} staging backlog"),
                format!("returned excluded request {request} to the {project} staging backlog"),
                &dry_run,
            ))
        }
        RemoteCommand::StageRequest {
            project,
            staging,
            request,
            remove_exclusion,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.stage_request(&project, &staging, request, remove_exclusion, &dry_run)?;
            Ok(staging_mutation_result(
                json!({"project": project, "staging": staging, "request": request, "remove_exclusion": remove_exclusion}),
                format!("project: {project} staging: {staging} request: {request}"),
                format!("stage request {request} into {staging}"),
                format!("staged request {request} into {staging}"),
                &dry_run,
            ))
        }
        RemoteCommand::UnstageRequest {
            project,
            staging,
            request,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.unstage_request(&project, &staging, request, &dry_run)?;
            Ok(staging_mutation_result(
                json!({"project": project, "staging": staging, "request": request}),
                format!("project: {project} staging: {staging} request: {request}"),
                format!("remove request {request} from staging {staging}"),
                format!("removed request {request} from staging {staging}"),
                &dry_run,
            ))
        }
        RemoteCommand::AcceptStaging {
            project,
            staging,
            force,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.accept_staging_project(&project, &staging, force, &dry_run)?;
            Ok(staging_mutation_result(
                json!({"project": project, "staging": staging, "force": force}),
                format!("project: {project} staging: {staging}"),
                format!("queue the accept of staging {staging} into {project}"),
                format!("queued the accept of staging {staging} into {project}"),
                &dry_run,
            ))
        }
        RemoteCommand::RegisterStaging { project, staging } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.register_staging_project(&project, &staging, &dry_run)?;
            Ok(staging_mutation_result(
                json!({"project": project, "staging": staging}),
                format!("project: {project} staging: {staging}"),
                format!("register {staging} as a staging project of {project}"),
                format!("registered {staging} as a staging project of {project}"),
                &dry_run,
            ))
        }

        RemoteCommand::StagingLock { project, namespace } => {
            let target = StagingLockTarget {
                project: project.clone(),
                namespace: namespace.clone(),
            };
            let lock = client.staging_lock(&target)?;
            let text = with_header(
                &format!("project: {project} namespace: {namespace}"),
                match &lock {
                    Some(lock) => format!(
                        "locked_by: {}\nreason: {}\ntimestamp: {}",
                        lock.user, lock.reason, lock.timestamp
                    ),
                    None => "no staging lock".to_string(),
                },
            );
            let payload = json!({
                "project": project,
                "namespace": namespace,
                "lock": lock.as_ref().map(|lock| json!({
                    "user": lock.user,
                    "reason": lock.reason,
                    "timestamp": lock.timestamp,
                })),
            });
            Ok(CommandOutput::new(payload, text))
        }
        RemoteCommand::SetStagingLock {
            project,
            namespace,
            user,
            reason,
            timestamp,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            let target = StagingLockTarget {
                project: project.clone(),
                namespace: namespace.clone(),
            };
            let timestamp = match timestamp {
                Some(timestamp) => timestamp,
                None => staging_lock_now()?,
            };
            let lock = StagingLock {
                user: user.clone(),
                reason: reason.clone(),
                timestamp: timestamp.clone(),
            };
            client.set_staging_lock(&target, &lock, &dry_run)?;
            Ok(staging_mutation_result(
                json!({"project": project, "namespace": namespace, "user": user, "reason": reason, "timestamp": timestamp}),
                format!("project: {project} namespace: {namespace}"),
                format!("take the staging lock on {project} for {user} ({reason})"),
                format!("took the staging lock on {project} for {user} ({reason})"),
                &dry_run,
            ))
        }
        RemoteCommand::ClearStagingLock { project, namespace } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            let target = StagingLockTarget {
                project: project.clone(),
                namespace: namespace.clone(),
            };
            client.clear_staging_lock(&target, &dry_run)?;
            Ok(staging_mutation_result(
                json!({"project": project, "namespace": namespace}),
                format!("project: {project} namespace: {namespace}"),
                format!("clear the staging lock on {project}"),
                format!("cleared the staging lock on {project}"),
                &dry_run,
            ))
        }
        RemoteCommand::PackageLog {
            project,
            package,
            range,
            limit,
        } => {
            let parsed = range.as_deref().map(RevisionRange::parse).transpose()?;
            let entries = client.package_log(&project, &package, parsed.as_ref(), limit)?;
            let payload = json!({
                "project": project,
                "package": package,
                "range": range,
                "limit": limit,
                "entries": entries.iter().map(history_entry_json).collect::<Vec<_>>(),
            });
            Ok(CommandOutput::new(
                payload,
                with_header(
                    &format!("project: {project} package: {package}"),
                    render_history(&entries)?,
                ),
            ))
        }
        RemoteCommand::RevisionPatch {
            project,
            package,
            rev,
        } => {
            // The revision validates after the client resolves:
            // revision 0 reports InvalidInput once credentials resolve.
            validate_project_package(&project, &package)?;
            assert_obs_revision(Some(&RevisionSpec::Rev(rev)))?;
            let patch = client.revision_patch(&project, &package, rev)?;
            let payload = json!({
                "project": project,
                "package": package,
                "rev": rev,
                "files": patch.files.iter().map(file_patch_json).collect::<Vec<_>>(),
            });
            let text = render_revision_patch(&patch);
            // Content stays verbatim; only the synthetic empty line
            // carries the header (design rule 1).
            let text = if patch.files.is_empty() {
                with_header(&format!("project: {project} package: {package}"), text)
            } else {
                text
            };
            Ok(CommandOutput::new(payload, text))
        }
        RemoteCommand::ProjectMeta { project } => {
            let meta = client.project_meta(&project)?;
            let payload = project_meta_json(&meta);
            Ok(CommandOutput::new(payload, render_project_meta(&meta)))
        }
        RemoteCommand::PackageMeta { project, package } => {
            let meta = client.package_meta(&project, &package)?;
            let payload = package_meta_json(&meta);
            Ok(CommandOutput::new(payload, render_package_meta(&meta)))
        }
        RemoteCommand::PackageScmsync { project, package } => {
            let meta = client.package_meta(&project, &package)?;
            // The obsinfo body travels with the URL when the URL
            // came from the fallback: its `trackingbranch:` line
            // names the branch the revision pins, which the
            // composed `{url}#{revision}` URL does not carry.
            let (scmsync, tracking_branch) =
                match client.package_scmsync_with_obsinfo(meta.scmsync, &project, &package)? {
                    Some((url, body)) => (
                        Some(url),
                        body.as_deref().and_then(parse_obsinfo_tracking_branch),
                    ),
                    None => (None, None),
                };
            let CommandOutput { payload, text, .. } = package_scmsync_payload(
                &project,
                &package,
                scmsync.as_deref(),
                tracking_branch.as_deref(),
            )?;
            Ok(CommandOutput::new(payload, text))
        }
        RemoteCommand::SetProjectMeta {
            project,
            title,
            description,
            url,
            scmsync,
            devel_project,
            kind,
            add_person,
            remove_person,
            from_file,
        } => {
            // No up-front check of --kind or --devel-project here:
            // both are validated behind the would-change comparison
            // — in `merge_project_meta` and in the write path's
            // `edit_project_meta_doc` — so a flag naming the held
            // value is a no-op even when the held value is outside
            // the local set. Checking as typed would refuse a
            // dry-run live would no-op on.
            if let Some(path) = from_file {
                let meta = read_project_meta_file(&path)?;
                let fields = vec![format!("from-file: {}", path.display())];
                let dry_run = DryRun::new(!live).with_debug(debug.clone());
                client.set_project_meta(&project, &meta, &dry_run)?;
                let plan = if dry_run.enabled() {
                    Some(dry_run.plan())
                } else {
                    None
                };
                // The from-file write is the only sub-operation, so
                // the meta slice is the whole plan.
                let meta_plan = plan.clone();
                return Ok(set_project_meta_result(
                    &meta,
                    &fields,
                    dry_run.enabled(),
                    plan,
                    meta_plan,
                ));
            }
            let flags = ProjectMetaFlags {
                title,
                description,
                url,
                scmsync,
                devel_project,
                kind,
                add_person: parse_person_roles(&add_person)?,
                remove_person: {
                    validate_person_logins(&remove_person)?;
                    dedupe_logins(remove_person)
                },
            };
            let fields = project_meta_fields(&flags)?;
            validate_person_roles(&flags.add_person, &format!("project {project:?}"))?;
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            // The merge starts from the current meta, even in dry-run: merging from empty meta plans the wrong write.
            let needs_current = flags.has_fields() || flags.has_person_changes();
            let (snapshot, current) = if needs_current {
                client.read_project_meta(&project)?
            } else {
                (String::new(), empty_project_meta(&project))
            };
            let removals = if needs_current {
                plan_project_removals(&project, &current, &flags.remove_person, &flags.add_person)?
            } else {
                Vec::new()
            };
            let mut merged = merge_project_meta(&current, &flags)?;
            // The meta write's own plan lines: the person changes
            // record into the same shared plan after this call.
            let meta_plan_start = dry_run.plan().len();
            if flags.has_fields() {
                client.set_project_meta_from_snapshot(&project, &merged, &dry_run, &snapshot)?;
            }
            let meta_plan = if dry_run.enabled() {
                Some(dry_run.plan()[meta_plan_start..].to_vec())
            } else {
                None
            };
            apply_project_person_changes(&client, &project, &removals, &flags, &dry_run)?;
            let result_meta = if flags.has_person_changes() {
                if live {
                    client.project_meta(&project)?
                } else {
                    // The dry-run result mirrors the live re-read:
                    // the planned removals leave the displayed meta
                    // and the planned grants join it.
                    for (login, roles) in &removals {
                        for role in roles {
                            merged
                                .persons
                                .retain(|entry| !(entry.name == *login && entry.role == *role));
                        }
                    }
                    apply_person_adds(&mut merged.persons, &flags.add_person);
                    merged
                }
            } else {
                merged
            };
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(set_project_meta_result(
                &result_meta,
                &fields,
                dry_run.enabled(),
                plan,
                meta_plan,
            ))
        }
        RemoteCommand::SetPackageMeta {
            project,
            package,
            title,
            description,
            url,
            scmsync,
            releasename,
            devel_project,
            devel_package,
            add_person,
            remove_person,
            from_file,
            force,
        } => {
            let bypass = DevelGuardBypass::from_flag(force);
            if let Some(path) = from_file {
                let meta = read_package_meta_file(&path)?;
                let fields = vec![format!("from-file: {}", path.display())];
                let dry_run = DryRun::new(!live).with_debug(debug.clone());
                client.set_package_meta(&project, &package, &meta, &dry_run, bypass)?;
                let plan = if dry_run.enabled() {
                    Some(dry_run.plan())
                } else {
                    None
                };
                // The from-file write is the only sub-operation, so
                // the meta slice is the whole plan.
                let meta_plan = plan.clone();
                return Ok(set_package_meta_result(
                    &meta,
                    &fields,
                    bypass,
                    dry_run.enabled(),
                    plan,
                    meta_plan,
                ));
            }
            let flags = PackageMetaFlags {
                title,
                description,
                url,
                scmsync,
                releasename,
                devel_project,
                devel_package,
                add_person: parse_person_roles(&add_person)?,
                remove_person: {
                    validate_person_logins(&remove_person)?;
                    dedupe_logins(remove_person)
                },
            };
            let fields = package_meta_fields(&flags)?;
            validate_person_roles(
                &flags.add_person,
                &format!("package {project:?}/{package:?}"),
            )?;
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            // The merge starts from the current meta, even in dry-run: merging from empty meta plans the wrong write.
            let needs_current = flags.has_fields() || flags.has_person_changes();
            let (snapshot, current) = if needs_current {
                client.read_package_meta(&project, &package)?
            } else {
                (String::new(), empty_package_meta(&project, &package))
            };
            let removals = if needs_current {
                plan_package_removals(&project, &package, &current, &flags.remove_person)?
            } else {
                Vec::new()
            };
            let mut merged = merge_package_meta(&current, &flags)?;
            // The meta write's own plan lines: the person changes
            // record into the same shared plan after this call.
            let meta_plan_start = dry_run.plan().len();
            if flags.has_fields() {
                client.set_package_meta_from_snapshot(
                    &project, &package, &merged, &dry_run, bypass, &snapshot,
                )?;
            }
            let meta_plan = if dry_run.enabled() {
                Some(dry_run.plan()[meta_plan_start..].to_vec())
            } else {
                None
            };
            apply_package_person_changes(
                &client, &project, &package, &removals, &flags, &dry_run, bypass,
            )?;
            let result_meta = if flags.has_person_changes() {
                if live {
                    client.package_meta(&project, &package)?
                } else {
                    // The dry-run result mirrors the live re-read:
                    // the planned removals leave the displayed meta
                    // and the planned grants join it.
                    for (login, roles) in &removals {
                        for role in roles {
                            merged
                                .persons
                                .retain(|entry| !(entry.name == *login && entry.role == *role));
                        }
                    }
                    apply_person_adds(&mut merged.persons, &flags.add_person);
                    merged
                }
            } else {
                merged
            };
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(set_package_meta_result(
                &result_meta,
                &fields,
                bypass,
                dry_run.enabled(),
                plan,
                meta_plan,
            ))
        }
        RemoteCommand::UpdatePackageMetaFromSpec {
            project,
            package,
            spec,
            force,
        } => {
            let bypass = DevelGuardBypass::from_flag(force);
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.update_package_meta_from_spec(
                &project,
                &package,
                spec.as_deref(),
                &dry_run,
                bypass,
            )?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(update_package_meta_from_spec_result(
                &project,
                &package,
                &spec,
                bypass,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::ConvertToGitea {
            project,
            package,
            repo,
            org,
            branch,
            description,
            private,
            gitea_instance,
            scmsync_base,
            force,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            // The Gitea client resolves before the plan: the
            // conversion reads Gitea, and the plan requires
            // credentials even though it clones nothing.
            let gitea = cli_gitea::gitea_client(&http, debug, gitea_instance.as_deref())?;
            if dry_run.enabled() {
                return convert_to_gitea_plan(
                    &project,
                    &package,
                    repo.as_deref(),
                    org.as_deref(),
                    branch.as_deref(),
                    description.as_deref(),
                    scmsync_base.as_deref(),
                    private,
                    &dry_run,
                );
            }
            // The names — and, with --org, the derived team name
            // and description — validate after both clients
            // resolve: a bad name fails as InvalidInput once
            // credentials resolve. The live path re-validates
            // them after its server reads.
            let names = convert_to_gitea_names(
                &project,
                &package,
                repo.as_deref(),
                org.as_deref(),
                branch.as_deref(),
                description.as_deref(),
                scmsync_base.as_deref(),
            )?;
            if let Some(org) = org.as_deref() {
                validate_convert_org_team(org, &names.repo)?;
            }
            convert_to_gitea(
                &client,
                &gitea,
                &project,
                &package,
                repo.as_deref(),
                org.as_deref(),
                branch.as_deref(),
                description.as_deref(),
                scmsync_base.as_deref(),
                private,
                force,
                &dry_run,
            )
        }
        RemoteCommand::SearchPackages {
            term,
            exact,
            devel_project,
        } => {
            // The missing-term refusal validates after the client:
            // an invocation with neither a term nor --devel-project
            // reports InvalidInput once credentials resolve.
            if term.is_none() && devel_project.is_none() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "search-packages needs a term unless --devel-project is given",
                ));
            }
            let (matches, label, header) = match (term.as_deref(), devel_project.as_deref()) {
                (Some(term), Some(devel)) => (
                    client.search_packages_by_devel_project(devel, Some(term))?,
                    format!("{term} in devel project {devel}"),
                    format!("term: {term} devel-project: {devel}"),
                ),
                (None, Some(devel)) => (
                    client.search_packages_by_devel_project(devel, None)?,
                    format!("devel project {devel}"),
                    format!("devel-project: {devel}"),
                ),
                (Some(term), None) => (
                    client.search_packages(term)?,
                    term.to_string(),
                    format!("term: {term}"),
                ),
                (None, None) => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "search-packages needs a term unless --devel-project is given",
                    ));
                }
            };
            let matches = match term.as_deref() {
                Some(term) => apply_exact(matches, term, exact, |match_| match_.name.as_str()),
                // `--exact` requires a term (clap), so there is
                // nothing to filter exactly on here.
                None => matches,
            };
            let payload = json!({
                "term": term,
                "exact": exact,
                "devel_project": devel_project,
                "packages": matches.iter().map(package_match_json).collect::<Vec<_>>(),
            });
            Ok(CommandOutput::new(
                payload,
                with_header(&header, render_package_matches(&label, &matches)?),
            ))
        }
        RemoteCommand::DevelPackages { devel_project } => {
            let packages = client.devel_packages(&devel_project)?;
            devel_packages_result(&devel_project, packages)
        }
        RemoteCommand::SearchProjects { term, exact } => {
            let matches = apply_exact(client.search_projects(&term)?, &term, exact, |match_| {
                match_.name.as_str()
            });
            let payload = json!({
                "term": term,
                "exact": exact,
                "projects": matches.iter().map(project_match_json).collect::<Vec<_>>(),
            });
            Ok(CommandOutput::new(
                payload,
                with_header(
                    &format!("term: {term}"),
                    render_project_matches(&term, &matches)?,
                ),
            ))
        }
        RemoteCommand::SearchProjectsByPerson { userid } => {
            let matches = client.search_projects_by_person(&userid)?;
            let text = with_header(
                &format!("login: {userid}"),
                render_project_matches(&userid, &matches)?,
            );
            let payload = json!({
                "login": userid,
                "projects": matches.iter().map(project_match_json).collect::<Vec<_>>(),
            });
            Ok(CommandOutput::new(payload, text))
        }
        RemoteCommand::SearchPackagesByPerson { userid } => {
            let matches = client.search_packages_by_person(&userid)?;
            let text = with_header(
                &format!("login: {userid}"),
                render_package_matches(&userid, &matches)?,
            );
            let payload = json!({
                "login": userid,
                "packages": matches.iter().map(package_match_json).collect::<Vec<_>>(),
            });
            Ok(CommandOutput::new(payload, text))
        }
        RemoteCommand::CountScmsyncProjects { url_prefix } => {
            let count = client.count_scmsync_projects(&url_prefix)?;
            let text = with_header(
                &format!("url-prefix: {url_prefix}"),
                format!("count: {count}"),
            );
            let payload = json!({
                "url_prefix": url_prefix,
                "count": count,
            });
            Ok(CommandOutput::new(payload, text))
        }
        RemoteCommand::ListScmsyncProjects {
            url_prefix,
            limit,
            offset,
        } => {
            let list = client.list_scmsync_projects(&url_prefix, limit, offset)?;
            let payload = json!({
                "url_prefix": url_prefix,
                "limit": limit,
                "offset": offset,
                "matches": list.matches,
                "truncated": list.truncated(),
                "projects": list.projects,
            });
            Ok(CommandOutput::new(
                payload,
                with_header(
                    &format!("url-prefix: {url_prefix}"),
                    render_scmsync_projects(&url_prefix, &list)?,
                ),
            ))
        }
        RemoteCommand::Owners {
            project,
            package,
            verbose,
        } => {
            let owners = client.owners(&project, &package)?;
            let payload = json!({
                "project": project,
                "package": package,
                "owners": owners.iter().map(owner_json).collect::<Vec<_>>(),
            });
            Ok(CommandOutput::new(
                payload,
                with_header(
                    &format!("project: {project} package: {package}"),
                    render_owners(&owners, verbose),
                ),
            ))
        }
        RemoteCommand::OwnersForBinary { binary, verbose } => {
            let owners = client.owners_for_binary(&binary)?;
            let payload = json!({
                "binary": binary,
                "owners": owners.iter().map(owner_json).collect::<Vec<_>>(),
            });
            Ok(CommandOutput::new(
                payload,
                with_header(
                    &format!("binary: {binary}"),
                    render_owners(&owners, verbose),
                ),
            ))
        }
        RemoteCommand::OwnersForPackage { package, verbose } => {
            let owners = client.owners_for_package(&package)?;
            let payload = json!({
                "package": package,
                "owners": owners.iter().map(owner_json).collect::<Vec<_>>(),
            });
            Ok(CommandOutput::new(
                payload,
                with_header(
                    &format!("package: {package}"),
                    render_owners(&owners, verbose),
                ),
            ))
        }
        RemoteCommand::Maintainers { project, package } => {
            let maintainers = client.maintainers(&project, &package)?;
            maintainers_result(&project, &package, maintainers)
        }
        RemoteCommand::ProjectMaintainers { project } => {
            let maintainers = client.project_maintainers(&project)?;
            project_maintainers_result(&project, maintainers)
        }
        RemoteCommand::MaintainersUnion { project, package } => maintainers_union(
            &http, &client, debug, instance, &instances, &project, &package,
        ),
        RemoteCommand::MaintainerAdd {
            project,
            package,
            person,
            group,
            role,
            bypass_devel_guard,
        } => maintainer_command(
            &client,
            debug,
            live,
            "add",
            &project,
            package.as_deref(),
            person.as_deref(),
            group.as_deref(),
            &role,
            None,
            bypass_devel_guard,
        ),
        RemoteCommand::MaintainerDelete {
            project,
            package,
            person,
            group,
            role,
            force,
            bypass_devel_guard,
        } => maintainer_command(
            &client,
            debug,
            live,
            "delete",
            &project,
            package.as_deref(),
            person.as_deref(),
            group.as_deref(),
            &role,
            Some(force),
            bypass_devel_guard,
        ),
        RemoteCommand::SetBugowner {
            project,
            package,
            person,
            group,
            force,
            bypass_devel_guard,
        } => maintainer_command(
            &client,
            debug,
            live,
            "set-bugowner",
            &project,
            package.as_deref(),
            person.as_deref(),
            group.as_deref(),
            "bugowner",
            Some(force),
            bypass_devel_guard,
        ),
        RemoteCommand::Whois { login } => {
            let login = resolve_whois_login(&login, client.credentials())?;
            let person = client.whois(&login)?;
            let payload = person_json(&person);
            Ok(CommandOutput::new(payload, render_person(&person)))
        }
        RemoteCommand::GroupMembers { group } => {
            let members = client.group_members(&group)?;
            Ok(group_members_result(&group, &members))
        }
        RemoteCommand::Notifications {
            kind,
            read,
            project,
            group,
        } => {
            let query = NotificationQuery {
                kind: kind.clone(),
                read,
                project: project.clone(),
                group: group.clone(),
            };
            let notifications = client.notifications(&query)?;
            Ok(notifications_result(
                kind.as_deref(),
                read,
                project.as_deref(),
                group.as_deref(),
                &notifications,
            ))
        }
        RemoteCommand::LinkTarget { project, package } => {
            let target = client.link_target(&project, &package)?;
            Ok(link_target_result(&project, &package, &target))
        }
        RemoteCommand::ExpandLink {
            project,
            package,
            rev,
        } => {
            let rev = rev.as_deref().map(RevisionSpec::parse).transpose()?;
            let expanded = client.expand_link(&project, &package, rev.as_ref())?;
            expand_link_result(&project, &package, rev.as_ref(), &expanded)
        }
        RemoteCommand::ProjectDiff {
            old,
            new,
            include,
            exclude,
            annotate_requests,
        } => {
            let include_refs: Vec<&str> = include.iter().map(String::as_str).collect();
            let exclude_refs: Vec<&str> = exclude.iter().map(String::as_str).collect();
            let packages =
                client.project_diff(&old, &new, &include_refs, &exclude_refs, annotate_requests)?;
            let payload = json!({
                "old": old,
                "new": new,
                "include": include,
                "exclude": exclude,
                "annotate_requests": annotate_requests,
                "packages": packages.iter().map(package_diff_json).collect::<Vec<_>>(),
            });
            let text = render_project_diff(&packages)?;
            // Content stays verbatim; only the synthetic empty line
            // carries the header (design rule 1).
            let text = if packages.is_empty() {
                with_header(&format!("old: {old} new: {new}"), text)
            } else {
                text
            };
            Ok(CommandOutput::new(payload, text))
        }
        RemoteCommand::DevelProject {
            package,
            target_project,
        } => {
            // The library op takes the project explicitly since
            // #77; the CLI defaults it to Factory (issue #174).
            let target = target_project.as_deref().unwrap_or(FACTORY_PROJECT);
            let devel = client.devel_project(target, &package)?;
            Ok(devel_project_result(target, &package, devel))
        }
        RemoteCommand::Versions { package } => {
            let versions = client.package_versions(&package)?;
            versions_result(&package, versions)
        }
        RemoteCommand::SleMembership { project, package } => {
            let membership = client.sle_membership(&project, &package)?;
            Ok(sle_membership_result(&project, &package, &membership))
        }
        RemoteCommand::PublishedVersion {
            project,
            repository,
            package,
            arch,
        } => {
            let arch = arch.as_deref().unwrap_or("x86_64");
            let versions = client.published_version(&project, &repository, &package, arch)?;
            published_version_result(&project, &repository, &package, arch, versions)
        }
        RemoteCommand::DiffPackages {
            old_project,
            old_package,
            new_project,
            new_package,
        } => {
            let files =
                client.diff_packages(&old_project, &old_package, &new_project, &new_package)?;
            let payload = json!({
                "old_project": old_project,
                "old_package": old_package,
                "new_project": new_project,
                "new_package": new_package,
                "files": files.iter().map(file_patch_json).collect::<Vec<_>>(),
            });
            let text = render_diff_packages(&files);
            // Content stays verbatim; only the synthetic empty line
            // carries the header (design rule 1).
            let text = if files.is_empty() {
                with_header(
                    &format!("old: {old_project}/{old_package} new: {new_project}/{new_package}"),
                    text,
                )
            } else {
                text
            };
            Ok(CommandOutput::new(payload, text))
        }
        RemoteCommand::RepoAdd {
            project,
            name,
            arch,
            path,
            disable_publish,
        } => {
            let paths = parse_repo_paths(&path)?;
            let repository = Repository {
                name: name.clone(),
                arch: arch.clone(),
                paths,
                rebuild: None,
                block: None,
                linkedbuild: None,
                downloads: vec![],
                release_targets: vec![],
                hostsystem: vec![],
            };
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            // The add plans after the client resolves: a dry-run
            // plan requires credentials, and a live run reports a
            // bad name or repository as InvalidInput.
            ObsClient::add_repository_plan(&project, &repository, disable_publish, &dry_run)?;
            if !live {
                return Ok(repo_add_result(
                    &project,
                    &name,
                    &repository,
                    disable_publish,
                    AddRepositoryOutcome::Unchanged,
                    &dry_run,
                ));
            }
            let outcome =
                client.add_repository(&project, &repository, disable_publish, &dry_run)?;
            Ok(repo_add_result(
                &project,
                &name,
                &repository,
                disable_publish,
                outcome,
                &dry_run,
            ))
        }
        RemoteCommand::RepoRemove { project, name } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            // The remove plans after the client resolves: a dry-run
            // plan requires credentials, and a live run reports a
            // bad name as InvalidInput.
            ObsClient::remove_repository_plan(&project, &name, &dry_run)?;
            if !live {
                return Ok(repo_remove_result(&project, &name, false, &dry_run));
            }
            let changed = client.remove_repository(&project, &name, &dry_run)?;
            Ok(repo_remove_result(&project, &name, changed, &dry_run))
        }
        RemoteCommand::RepoDisable {
            project,
            package,
            name,
            force,
        } => {
            let bypass = DevelGuardBypass::from_flag(force);
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            let changed =
                client.disable_package_repository(&project, &package, &name, &dry_run, bypass)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            // In dry-run the library reports no change for both skip and would-change, so `changed` is derived from the recorded plan; live keeps the library's answer.
            let changed = if dry_run.enabled() {
                dry_run_would_change(&plan)
            } else {
                changed
            };
            let payload = json!({
                "project": project,
                "package": package,
                "repository": name,
                "changed": changed,
                "bypass_devel_guard": bypass.bypasses(),
            });
            let suffix = plan_bypass_suffix(bypass);
            let result_line = if dry_run.enabled() {
                if let Some(skip) = dry_run_skip_result_line(&plan) {
                    skip
                } else {
                    format!(
                        "dry-run: would disable repository {name} for package {project}/{package}{suffix}"
                    )
                }
            } else if changed {
                format!("disabled repository {name} for package {project}/{package}{suffix}")
            } else {
                format!(
                    "repository {name} already disabled for package {project}/{package}{suffix}"
                )
            };
            Ok(mutation_result(
                payload,
                format!("project: {project} package: {package} repository: {name}"),
                result_line,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::RepoEnable {
            project,
            package,
            name,
            force,
        } => {
            let bypass = DevelGuardBypass::from_flag(force);
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            let changed =
                client.enable_package_repository(&project, &package, &name, &dry_run, bypass)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            // In dry-run the library reports no change for both skip and would-change, so `changed` is derived from the recorded plan; live keeps the library's answer.
            let changed = if dry_run.enabled() {
                dry_run_would_change(&plan)
            } else {
                changed
            };
            let payload = json!({
                "project": project,
                "package": package,
                "repository": name,
                "changed": changed,
                "bypass_devel_guard": bypass.bypasses(),
            });
            let suffix = plan_bypass_suffix(bypass);
            let result_line = if dry_run.enabled() {
                if let Some(skip) = dry_run_skip_result_line(&plan) {
                    skip
                } else {
                    format!(
                        "dry-run: would enable repository {name} for package {project}/{package}{suffix}"
                    )
                }
            } else if changed {
                format!("enabled repository {name} for package {project}/{package}{suffix}")
            } else {
                format!("repository {name} already enabled for package {project}/{package}{suffix}")
            };
            Ok(mutation_result(
                payload,
                format!("project: {project} package: {package} repository: {name}"),
                result_line,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::UploadFile {
            project,
            package,
            file,
            from,
            binary,
            force,
        } => {
            let bypass = DevelGuardBypass::from_flag(force);
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            let rev = if binary {
                // Streamed from disk, never buffered: a tarball
                // past the in-memory body cap uploads whole.
                client.upload_file_from_path(&project, &package, &file, &from, &dry_run, bypass)?
            } else {
                let content = read_local_file_text(&from)?;
                client.upload_file(&project, &package, &file, &content, &dry_run, bypass)?
            };
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(upload_file_result(
                &project,
                &package,
                &file,
                rev,
                bypass,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::CreateProject {
            project,
            title,
            description,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            // The create plans after the client resolves: a dry-run
            // plan requires credentials, and a live run reports a
            // bad name as InvalidInput.
            ObsClient::create_project_plan(&project, &title, &description, &dry_run)?;
            if !live {
                return Ok(create_project_result(
                    &project,
                    &title,
                    &description,
                    dry_run.enabled(),
                    Some(dry_run.plan()),
                ));
            }
            client.create_project(&project, &title, &description, &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(create_project_result(
                &project,
                &title,
                &description,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::CreatePackage {
            project,
            package,
            title,
            description,
            scmsync,
            force,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            let options = CreatePackageOptions {
                scmsync: scmsync.clone(),
                force,
            };
            // The create plans after the client resolves: a dry-run
            // plan requires credentials, and a live run reports a
            // bad name as InvalidInput. Both paths plan — the plain
            // create and the scmsync/force one.
            if scmsync.is_some() || force {
                ObsClient::create_package_with_options_plan(
                    &project,
                    &package,
                    &title,
                    &description,
                    &options,
                    &dry_run,
                )?;
            } else {
                ObsClient::create_package_plan(&project, &package, &title, &description, &dry_run)?;
            }
            if !live {
                return Ok(create_package_result(
                    &project,
                    &package,
                    &title,
                    &description,
                    &options,
                    dry_run.enabled(),
                    Some(dry_run.plan()),
                ));
            }
            if scmsync.is_some() || force {
                client.create_package_with_options(
                    &project,
                    &package,
                    &title,
                    &description,
                    &options,
                    &dry_run,
                )?;
            } else {
                client.create_package(&project, &package, &title, &description, &dry_run)?;
            }
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(create_package_result(
                &project,
                &package,
                &title,
                &description,
                &options,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::CreateGroup {
            title,
            email,
            members,
            maintainers,
        } => {
            let group = GroupDefinition {
                title,
                email,
                members,
                maintainers,
            };
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            // The write plans after the client resolves: a dry-run
            // plan requires credentials, and a live run reports a
            // bad title, email or login as InvalidInput.
            ObsClient::create_group_plan(&group, &dry_run)?;
            if !live {
                return Ok(create_group_result(
                    &group,
                    dry_run.enabled(),
                    Some(dry_run.plan()),
                ));
            }
            client.create_group(&group, &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(create_group_result(&group, dry_run.enabled(), plan))
        }
        RemoteCommand::CreateToken {
            operation,
            project,
            package,
            description,
            scm_token,
        } => {
            let scm_token = {
                let env = snapshot_env(&[SCM_TOKEN_VAR, SCM_TOKEN_FILE_VAR])?;
                effective_scm_token(
                    scm_token,
                    &|name| env.get(name).cloned(),
                    &read_secret_file_production,
                )?
            };
            let options = CreateTokenOptions {
                operation,
                project,
                package,
                description: description.filter(|d| !d.is_empty()),
                scm_token,
            };
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            // The create plans after the client resolves: a dry-run
            // plan requires credentials, and a live run reports a
            // bad option as InvalidInput.
            ObsClient::create_token_plan(&options, &dry_run)?;
            if !live {
                return Ok(create_token_result(
                    &options,
                    None,
                    dry_run.enabled(),
                    Some(dry_run.plan()),
                ));
            }
            let created = client.create_token(&options, &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(create_token_result(
                &options,
                created.as_ref(),
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::ListTokens => {
            let tokens = client.list_tokens()?;
            list_tokens_result(tokens)
        }
        RemoteCommand::DeleteToken { id } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            // The delete plans after the client resolves: a dry-run
            // plan requires credentials.
            ObsClient::delete_token_plan(id, &dry_run)?;
            if !live {
                return Ok(delete_token_result(
                    id,
                    dry_run.enabled(),
                    Some(dry_run.plan()),
                ));
            }
            client.delete_token(id, &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(delete_token_result(id, dry_run.enabled(), plan))
        }
        RemoteCommand::DeletePackage {
            project,
            package,
            force,
            message,
            bypass_devel_guard,
        } => {
            // Server force and the guard bypass are separate flags:
            // `--force` skips the open-request precheck and sends
            // `force=1`; only `--bypass-devel-guard` bypasses the
            // opt-in devel-project write guard. A delete that only
            // wants the guard bypassed must not silently revoke or
            // decline open requests.
            let options = DeletePackageOptions {
                force,
                message: message.clone(),
            };
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            let bypass = DevelGuardBypass::from_flag(bypass_devel_guard);
            client.delete_package(&project, &package, &options, &dry_run, bypass)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(delete_package_result(
                &project,
                &package,
                &options,
                bypass,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::DeleteLink {
            project,
            package,
            force,
        } => {
            let bypass = DevelGuardBypass::from_flag(force);
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.delete_link(&project, &package, &dry_run, bypass)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(delete_link_result(
                &project,
                &package,
                bypass,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::DeleteFile {
            project,
            package,
            file,
            force,
        } => {
            let bypass = DevelGuardBypass::from_flag(force);
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.delete_file(&project, &package, &file, &dry_run, bypass)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(delete_file_result(
                &project,
                &package,
                &file,
                bypass,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::DeleteProject {
            project,
            recursive,
            force,
            comment,
        } => {
            let options = DeleteProjectOptions {
                recursive,
                force,
                comment: comment.clone(),
            };
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            // The delete plans after the client resolves: a dry-run
            // plan requires credentials, and a live run reports a
            // bad name or comment as InvalidInput.
            ObsClient::delete_project_plan(&project, &options, &dry_run)?;
            if !live {
                return Ok(delete_project_result(
                    &project,
                    &options,
                    dry_run.enabled(),
                    Some(dry_run.plan()),
                ));
            }
            client.delete_project(&project, &options, &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(delete_project_result(
                &project,
                &options,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::UndeletePackage {
            project,
            package,
            force,
        } => {
            let bypass = DevelGuardBypass::from_flag(force);
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.undelete_package(&project, &package, &dry_run, bypass)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(undelete_package_result(
                &project,
                &package,
                bypass,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::UndeleteProject { project } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            // The restore plans after the client resolves: a dry-run
            // plan requires credentials, and a live run reports a
            // bad name as InvalidInput.
            ObsClient::undelete_project_plan(&project, &dry_run)?;
            if !live {
                return Ok(undelete_project_result(
                    &project,
                    dry_run.enabled(),
                    Some(dry_run.plan()),
                ));
            }
            client.undelete_project(&project, &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(undelete_project_result(&project, dry_run.enabled(), plan))
        }
        RemoteCommand::AggregatePackage {
            source_project,
            source_package,
            target_project,
            target_package,
            repository_map,
            no_sources,
            disable_publish,
            force,
        } => {
            let mappings = parse_repository_map(&repository_map)?;
            let options = AggregateOptions {
                repository_map: mappings,
                no_sources,
                disable_publish,
                force: DevelGuardBypass::from_flag(force),
            };
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            // The aggregate plans after the client resolves: a dry-run
            // plan requires credentials, and a live run reports a
            // bad name or a self-target as InvalidInput.
            ObsClient::aggregate_package_plan(
                &source_project,
                &source_package,
                &target_project,
                &target_package,
                &options,
                &dry_run,
            )?;
            if !live {
                return Ok(aggregate_package_result(
                    &source_project,
                    &source_package,
                    &target_project,
                    &target_package,
                    &options,
                    dry_run.enabled(),
                    Some(dry_run.plan()),
                ));
            }
            client.aggregate_package(
                &source_project,
                &source_package,
                &target_project,
                &target_package,
                &options,
                &dry_run,
            )?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(aggregate_package_result(
                &source_project,
                &source_package,
                &target_project,
                &target_package,
                &options,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::ReleasePackage {
            project,
            package,
            repository,
            arch,
            target_project,
            target_repository,
            set_release,
            no_delay,
        } => {
            let options = ReleaseOptions {
                repository,
                architecture: arch,
                target_project,
                target_repository,
                set_release,
                no_delay,
            };
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.release_package(&project, &package, &options, &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(release_package_result(
                &project,
                &package,
                &options,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::ReleaseProject {
            project,
            repository,
            arch,
            target_project,
            target_repository,
            set_release,
            no_delay,
        } => {
            let options = ReleaseOptions {
                repository,
                architecture: arch,
                target_project,
                target_repository,
                set_release,
                no_delay,
            };
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.release_project(&project, &options, &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(release_project_result(
                &project,
                &options,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::Lock {
            project,
            package,
            message,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            // The lock plans after the client resolves: a dry-run
            // plan requires credentials, and a live run reports a
            // bad name as InvalidInput.
            ObsClient::lock_plan(&project, package.as_deref(), message.as_deref(), &dry_run)?;
            if !live {
                return Ok(lock_result(
                    &project,
                    package.as_deref(),
                    message.as_deref(),
                    dry_run.enabled(),
                    Some(dry_run.plan()),
                ));
            }
            client.lock(&project, package.as_deref(), message.as_deref(), &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(lock_result(
                &project,
                package.as_deref(),
                message.as_deref(),
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::Unlock {
            project,
            package,
            message,
        } => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            // The unlock plans after the client resolves: a dry-run
            // plan requires credentials, and a live run reports a
            // bad name or a missing message as InvalidInput.
            ObsClient::unlock_plan(&project, package.as_deref(), &message, &dry_run)?;
            if !live {
                return Ok(unlock_result(
                    &project,
                    package.as_deref(),
                    &message,
                    dry_run.enabled(),
                    Some(dry_run.plan()),
                ));
            }
            client.unlock(&project, package.as_deref(), &message, &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(unlock_result(
                &project,
                package.as_deref(),
                &message,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::AddChannels {
            project,
            package,
            enable_all,
            skip_disabled,
        } => {
            let options = AddChannelsOptions {
                enable_all,
                skip_disabled,
            };
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.add_channels(&project, package.as_deref(), &options, &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(add_channels_result(
                &project,
                package.as_deref(),
                &options,
                dry_run.enabled(),
                plan,
            ))
        }
        RemoteCommand::AddContainers {
            project,
            package,
            extend_package_names,
        } => {
            let options = AddContainersOptions {
                extend_package_names,
            };
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            client.add_containers(&project, &package, &options, &dry_run)?;
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(add_containers_result(
                &project,
                &package,
                &options,
                dry_run.enabled(),
                plan,
            ))
        }
    }
}

/// The union lookup for one package: the OBS maintainers and the
/// git `_maintainership.json` entry for the package, merged. The
/// git side is read only when the package syncs from a repo, so
/// an OBS-native package never needs a Gitea token.
fn maintainers_union(
    http: &dyn HttpClient,
    client: &ObsClient,
    debug: &Debug,
    instance: Option<&str>,
    instances: &[(String, String)],
    project: &str,
    package: &str,
) -> Result<CommandOutput, GeectlError> {
    let owners = client.owners(project, package)?;
    let obs = obs_maintainers_with_scope(&owners, package);
    let meta = client.package_meta(project, package)?;
    // The meta may carry no `<scmsync>`, so the scmsync URL comes
    // from the meta-or-obsinfo detection, which also carries the
    // obsinfo body the repo resolution reads the project repo from.
    let scmsync = client.package_scmsync_with_obsinfo(meta.scmsync, project, package)?;
    let git = git_maintainers_for_package(http, debug, instance, instances, package, scmsync)?;
    let merged = union_maintainers(obs, git.names);
    maintainers_union_result(project, package, git.repo.as_deref(), git.status, merged)
}

/// The git side of a union lookup: the `owner/repo` the package
/// syncs from, when it syncs from anywhere, and what the git
/// index holds for the package.
struct GitMaintainers {
    repo: Option<String>,
    status: &'static str,
    names: Vec<String>,
}

/// The repo holding a package's `_maintainership.json`: the
/// obsinfo `projectscmsync` when the project syncs from one repo,
/// else the package's own scmsync URL. The file is a
/// project-level index — one file listing every package — so a
/// project-synced package's maintainers live in the project repo,
/// not in the package's own repo (which holds only its sources).
/// `None` when the package syncs from nowhere.
fn maintainership_repo_url(scmsync: Option<(String, Option<String>)>) -> Option<String> {
    let (url, body) = scmsync?;
    let project_repo = body.as_deref().and_then(parse_obsinfo_project_scmsync);
    Some(project_repo.unwrap_or(url))
}

/// Read the git side of a union lookup: the `_maintainership.json`
/// entry for the package in the repo holding its maintainership
/// (see `maintainership_repo_url`). A package with no scmsync URL
/// has no git side. A repo without the file reads as `no-file` —
/// the read 404s the same way when the repo itself is absent —
/// and a file without an entry for the package reads as
/// `no-entry`: both contribute nothing, and the status says
/// which. A malformed file stays an error.
fn git_maintainers_for_package(
    http: &dyn HttpClient,
    debug: &Debug,
    instance: Option<&str>,
    instances: &[(String, String)],
    package: &str,
    scmsync: Option<(String, Option<String>)>,
) -> Result<GitMaintainers, GeectlError> {
    let Some(repo_url) = maintainership_repo_url(scmsync) else {
        return Ok(GitMaintainers {
            repo: None,
            status: "no-scmsync",
            names: Vec::new(),
        });
    };
    let (gitea, parsed) = gitea_client_for_scmsync(http, debug, &repo_url, instance, instances)?;
    let repo = format!("{}/{}", parsed.owner, parsed.repo);
    match gitea.maintainership(&parsed.owner, &parsed.repo) {
        Ok(ship) => match ship.package_maintainers(package) {
            Ok(names) => Ok(GitMaintainers {
                repo: Some(repo),
                status: "ok",
                names,
            }),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(GitMaintainers {
                repo: Some(repo),
                status: "no-entry",
                names: Vec::new(),
            }),
            Err(err) => Err(err),
        },
        // Only a 404 reads as no file: a 410 is gone for good,
        // and reading it as an empty git side would drop the
        // maintainers silently.
        Err(err) if err.status() == Some(404) => Ok(GitMaintainers {
            repo: Some(repo),
            status: "no-file",
            names: Vec::new(),
        }),
        Err(err) => Err(err),
    }
}

/// A Gitea client for the host a scmsync URL names, with the
/// token resolved for that host: with `--instance`, strictly the
/// flagged alias's token; without it, the alias whose URL
/// matches the host, else the plain token for the configured
/// default URL (see `GiteaClient::with_base_resolved`). The
/// parsed URL comes back with the client, so the caller reads
/// the repo the URL names without parsing it twice.
fn gitea_client_for_scmsync<'a>(
    http: &'a dyn HttpClient,
    debug: &Debug,
    scmsync: &str,
    instance: Option<&str>,
    instances: &[(String, String)],
) -> Result<(GiteaClient<'a>, ScmsyncUrl), GeectlError> {
    let parsed = parse_scmsync_url(scmsync)?;
    // The parse already refused any scheme but https (or http
    // for a test instance), so the raw URL's scheme is one of
    // those, with an optional `git+` prefix.
    let scheme = scmsync
        .strip_prefix("git+")
        .unwrap_or(scmsync)
        .split("://")
        .next()
        .filter(|scheme| *scheme == "https" || *scheme == "http")
        .ok_or_else(|| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "invalid scmsync URL {}: no https/http scheme",
                    crate::url::sanitize_url_for_error(scmsync)
                ),
            )
        })?;
    let base = format!("{scheme}://{}", parsed.authority);
    let client = dispatch_for_call(
        instance,
        |alias| {
            let credentials = EnvGiteaAuth::credentials_for_instance(alias, instances)?;
            GiteaClient::with_base(http, &base, credentials)
        },
        || {
            let path = config::config_path()?;
            let file_config = config::load_config_at(&path)?;
            let default_url = config::gitea_base_url(&file_config)?;
            let names = EnvGiteaAuth::snapshot_names_for_url(&base, instances)?;
            let refs: Vec<&str> = names.iter().map(String::as_str).collect();
            let env = snapshot_env(&refs)?;
            GiteaClient::with_base_resolved(
                http,
                &base,
                &default_url,
                instances,
                &|name| env.get(name).cloned(),
                &read_secret_file_production,
            )
        },
    )?;
    Ok((client.with_debug(debug.clone()), parsed))
}

// ---------------------------------------------------------------------
// Per-command result builders: pure functions of the typed values, so
// every command's payload and text are unit-testable without a server.
// ---------------------------------------------------------------------

/// The `repo-add` result line: the repository and project, plus the
/// arch list and the rebuild-source paths — the repository's
/// definition, so the text carries the definition from the payload.
/// An empty arch or paths segment is omitted; with both empty the
/// definition parenthetical is omitted. The CLI requires a non-empty
/// arch and paths, so the omission is defensive rendering.
/// `disable_publish` is a
/// boolean, not an identifier: it reads as `(publish disabled)` on
/// the live line when set, the dry-run plan names it when set, and
/// the JSON payload carries it. `outcome` is the `add_repository`
/// return: `Added` reads "added"; `PublishDisabled` — the repository
/// was already there with the same definition and only the
/// publish-disable entry was written — reads "already present ...
/// publish-disable entry written", so the text agrees with the JSON
/// `changed: true`; `Unchanged` reads "already present" with
/// `changed: false`; dry-run always reads "would add" whatever
/// `outcome` says.
fn repo_add_result_line(
    name: &str,
    project: &str,
    arch: &[String],
    paths: &[(String, String)],
    disable_publish: bool,
    dry_run: bool,
    outcome: AddRepositoryOutcome,
) -> String {
    let mut segments = Vec::new();
    let arch = arch.join(", ");
    if !arch.is_empty() {
        segments.push(format!("arch: {arch}"));
    }
    let paths = paths
        .iter()
        .map(|(project, repository)| format!("{project}/{repository}"))
        .collect::<Vec<_>>()
        .join(", ");
    if !paths.is_empty() {
        segments.push(format!("paths: {paths}"));
    }
    let definition = if segments.is_empty() {
        String::new()
    } else {
        format!(" ({})", segments.join("; "))
    };
    let suffix = if disable_publish && !dry_run {
        " (publish disabled)"
    } else {
        ""
    };
    if dry_run {
        format!("dry-run: would add repository {name} to project {project}{definition}")
    } else if matches!(outcome, AddRepositoryOutcome::Added) {
        format!("added repository {name} to project {project}{definition}{suffix}")
    } else if matches!(outcome, AddRepositoryOutcome::PublishDisabled) {
        format!(
            "repository {name} already present in project {project} with the same definition{definition}{suffix}; publish-disable entry written"
        )
    } else {
        format!(
            "repository {name} already present in project {project} with the same definition{definition}{suffix}"
        )
    }
}

/// The `repo-add` result: the requested values and whether the
/// add changed anything, and the plan in dry-run. Shared by the
/// live arm and the client-free dry-run plan, so the two report
/// the same payload and line.
fn repo_add_result(
    project: &str,
    name: &str,
    repository: &Repository,
    disable_publish: bool,
    outcome: AddRepositoryOutcome,
    dry_run: &DryRun,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "repository": repository_json(repository),
        "disable_publish": disable_publish,
        "changed": outcome.changed(),
    });
    let result_line = repo_add_result_line(
        name,
        project,
        &repository.arch,
        &repository.paths,
        disable_publish,
        dry_run.enabled(),
        outcome,
    );
    let plan = if dry_run.enabled() {
        Some(dry_run.plan())
    } else {
        None
    };
    mutation_result(
        payload,
        format!("project: {project} repository: {name}"),
        result_line,
        dry_run.enabled(),
        plan,
    )
}

/// The `repo-remove` result: the requested values and whether the
/// remove changed anything, and the plan in dry-run. Shared by the
/// live arm and the client-free dry-run plan, so the two report
/// the same payload and line.
fn repo_remove_result(project: &str, name: &str, changed: bool, dry_run: &DryRun) -> CommandOutput {
    let payload = json!({
        "project": project,
        "repository": name,
        "changed": changed,
    });
    let result_line = if dry_run.enabled() {
        format!("dry-run: would remove repository {name} from project {project}")
    } else if changed {
        format!("removed repository {name} from project {project}")
    } else {
        format!("repository {name} not present in project {project}")
    };
    let plan = if dry_run.enabled() {
        Some(dry_run.plan())
    } else {
        None
    };
    mutation_result(
        payload,
        format!("project: {project} repository: {name}"),
        result_line,
        dry_run.enabled(),
        plan,
    )
}

/// Prepend the one-line coordinate header to a text rendering
/// (design rule 1): `header` first, then the body unchanged.
fn cat_result(
    project: &str,
    package: &str,
    file: &str,
    rev: Option<RevisionSpec>,
    content: String,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "package": package,
        "file": file,
        "rev": match &rev {
            None => Value::Null,
            Some(RevisionSpec::Rev(n)) => json!(n),
            Some(RevisionSpec::Md5(md5)) => json!(md5),
            Some(RevisionSpec::Sha(sha)) => json!(sha),
        },
        "content": content.clone(),
    });
    // Content commands render verbatim: the text IS the file.
    CommandOutput::new(payload, content)
}

/// The `download` result: the payload carries the coordinates, the
/// revision (the normalized spec string — a number or an md5 — or
/// null for latest), the written path, and the byte count; the text
/// carries the coordinate header and the confirmation line. The
/// bytes themselves ride neither rendering: the file is the output.
fn download_result(
    project: &str,
    package: &str,
    file: &str,
    rev: Option<&RevisionSpec>,
    output: &Path,
    bytes: u64,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "package": package,
        "file": file,
        "rev": rev.map(|spec| spec.to_string()),
        "path": output.to_string_lossy(),
        "size_bytes": bytes,
    });
    CommandOutput::new(
        payload,
        with_header(
            &format!("project: {project} package: {package} file: {file}"),
            format!("downloaded {file} ({bytes} bytes) to {}", output.display()),
        ),
    )
}

/// Read a local file as text for upload. A missing file, or a file
/// that is not valid UTF-8, is an input error naming the path: the
/// text upload takes text, and the bytes upload takes `--binary`.
fn read_local_file_text(path: &PathBuf) -> Result<String, GeectlError> {
    std::fs::read_to_string(path).map_err(|e| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("cannot read {}: {e}", path.display()),
        )
    })
}

/// The `upload-file` result: the payload carries the new revision (`null` in dry-run) and the bypass; the text carries both in the result line, so a `--force` op shows the bypass in the headline, not only the plan.
fn upload_file_result(
    project: &str,
    package: &str,
    file: &str,
    rev: Option<u64>,
    bypass: DevelGuardBypass,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "package": package,
        "file": file,
        "rev": rev,
        "bypass_devel_guard": bypass.bypasses(),
    });
    let suffix = plan_bypass_suffix(bypass);
    let result_line = if dry_run {
        format!("dry-run: would upload file {file} to project {project} package {package}{suffix}")
    } else {
        match rev {
            Some(rev) => format!(
                "uploaded file {file} to project {project} package {package} (revision {rev}){suffix}"
            ),
            None => format!("uploaded file {file} to project {project} package {package}{suffix}"),
        }
    };
    mutation_result(
        payload,
        format!("project: {project} package: {package} file: {file}"),
        result_line,
        dry_run,
        plan,
    )
}

/// The `create-project` result: the payload carries the title and
/// the description; the text carries the title and leaves the
/// description to the payload (long free text).
fn create_project_result(
    project: &str,
    title: &str,
    description: &str,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "title": title,
        "description": description,
    });
    let result_line = if dry_run {
        format!("dry-run: would create project {project} (title: {title})")
    } else {
        format!("created project {project} (title: {title})")
    };
    mutation_result(
        payload,
        format!("project: {project}"),
        result_line,
        dry_run,
        plan,
    )
}

/// The `create-package` result: the payload carries the title,
/// the description, the scmsync, and `force`; the text carries the
/// title and the scmsync and leaves the description to the payload
/// (long free text) and `force` to the dry-run plan (a boolean).
fn create_package_result(
    project: &str,
    package: &str,
    title: &str,
    description: &str,
    options: &CreatePackageOptions,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    // The scmsync is user-supplied and may carry userinfo: the result
    // names the sanitized URL, never the raw one — the same
    // sanitization the dry-run plan line already applies, so the
    // payload and the plan agree.
    let scmsync = options
        .scmsync
        .as_deref()
        .map(crate::url::sanitize_url_for_error);
    let payload = json!({
        "project": project,
        "package": package,
        "title": title,
        "description": description,
        "scmsync": scmsync,
        "force": options.force,
    });
    let definition = match &scmsync {
        Some(scmsync) => format!(" (title: {title}; scmsync: {scmsync})"),
        None => format!(" (title: {title})"),
    };
    let result_line = if dry_run {
        format!("dry-run: would create package {package} in project {project}{definition}")
    } else {
        format!("created package {package} in project {project}{definition}")
    };
    mutation_result(
        payload,
        format!("project: {project} package: {package}"),
        result_line,
        dry_run,
        plan,
    )
}

/// The effective SCM token for a token creation: the `--scm-token`
/// flag wins over the environment; without the flag,
/// `GEECTL_SCM_TOKEN` (or `GEECTL_SCM_TOKEN_FILE`) supplies it.
/// Both environment sources set is a configuration error (see
/// [`resolve_scm_token`]); the flag is never combined with them, it
/// replaces them.
fn effective_scm_token(
    flag: Option<SecretValue>,
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<SecretValue>, GeectlError> {
    match flag {
        Some(flag) => Ok(Some(flag)),
        None => resolve_scm_token(vars, read_file),
    }
}

/// The `create-group` result: the payload carries the whole
/// definition the write carried; the text carries the email and
/// the member and maintainer lists in the result line, naming
/// an unset email and an empty list as such — the write clears
/// them, and the result must not read as preserving them. The
/// text line is bounded like the dry-run plan: the payload
/// carries the complete lists, the line does not grow with
/// them.
fn create_group_result(
    group: &GroupDefinition,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "title": group.title,
        "email": group.email,
        "members": group.members,
        "maintainers": group.maintainers,
    });
    let email = match &group.email {
        Some(email) => format!("email: {}", truncate_plan_text(email)),
        None => "email: none".to_string(),
    };
    let list = |logins: &[String]| {
        if logins.is_empty() {
            "none".to_string()
        } else {
            truncate_plan_text(&logins.join(", "))
        }
    };
    let definition = format!(
        " ({email}; members: {}; maintainers: {})",
        list(&group.members),
        list(&group.maintainers)
    );
    let result_line = if dry_run {
        format!(
            "dry-run: would create or update group {}{definition}",
            group.title
        )
    } else {
        format!("created or updated group {}{definition}", group.title)
    };
    mutation_result(
        payload,
        format!("group: {}", group.title),
        result_line,
        dry_run,
        plan,
    )
}

/// The `create-token` result: the payload carries the operation,
/// the scope, and the description, plus the id and the secret of the
/// token just created; the text carries the id and the secret too —
/// the secret is printed once, at creation, and never shown again.
/// In dry-run there is no token yet, so the payload carries no id
/// and no secret. The description rides the payload only: the text
/// leaves it out (free text — the dry-run plan names it).
fn create_token_result(
    options: &CreateTokenOptions,
    created: Option<&CreatedToken>,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "operation": options.operation.as_str(),
        "project": options.project,
        "package": options.package,
        "description": options.description,
        "id": created.map(|created| created.id),
        "token": created.map(|created| created.token.expose()),
    });
    let scope = match (&options.project, &options.package) {
        (Some(project), Some(package)) => format!(" for package {package} in project {project}"),
        _ => String::new(),
    };
    let (result_line, secret_line) = match created {
        Some(created) => (
            format!(
                "created {} token {}{scope}",
                options.operation.as_str(),
                created.id,
            ),
            Some(format!("token: {}", created.token.expose())),
        ),
        None => (
            format!(
                "dry-run: would create {} token{scope}",
                options.operation.as_str(),
            ),
            None,
        ),
    };
    let header = match (&options.project, &options.package) {
        (Some(project), Some(package)) => format!(
            "operation: {} project: {project} package: {package}",
            options.operation.as_str(),
        ),
        _ => format!("operation: {}", options.operation.as_str()),
    };
    let CommandOutput {
        payload, mut text, ..
    } = mutation_result(payload, header, result_line, dry_run, plan);
    if let Some(secret_line) = secret_line {
        text.push('\n');
        text.push_str(&secret_line);
    }
    CommandOutput::new(payload, text)
}

/// The `list-tokens` result: the payload carries the tokens; the
/// text renders them as a table, or `no tokens`. The secret rides
/// both: listing is how a token is recovered, like `osc token`.
fn list_tokens_result(tokens: Vec<TokenEntry>) -> Result<CommandOutput, GeectlError> {
    let payload = json!({
        "tokens": tokens.iter().map(token_entry_json).collect::<Vec<_>>(),
    });
    Ok(CommandOutput::new(payload, render_token_entries(&tokens)?))
}

fn token_entry_json(entry: &TokenEntry) -> Value {
    json!({
        "id": entry.id,
        "token": entry.token.expose(),
        "kind": entry.kind,
        "description": entry.description,
        "enabled": entry.enabled,
        "triggered_at": entry.triggered_at,
        "project": entry.project,
        "package": entry.package,
    })
}

/// The tokens as a table. An empty list reads `no tokens`, not an
/// empty table.
fn render_token_entries(tokens: &[TokenEntry]) -> Result<String, GeectlError> {
    if tokens.is_empty() {
        return Ok("no tokens".to_string());
    }
    let rows: Vec<Vec<String>> = tokens
        .iter()
        .map(|entry| {
            vec![
                entry.id.to_string(),
                entry.token.expose().to_string(),
                entry.kind.clone(),
                entry.description.clone().unwrap_or_default(),
                entry.enabled.to_string(),
                entry.triggered_at.clone().unwrap_or_default(),
                entry.project.clone().unwrap_or_default(),
                entry.package.clone().unwrap_or_default(),
            ]
        })
        .collect();
    render_table(
        &[
            "ID",
            "TOKEN",
            "KIND",
            "DESCRIPTION",
            "ENABLED",
            "TRIGGERED AT",
            "PROJECT",
            "PACKAGE",
        ],
        &rows,
    )
}

/// The `delete-token` result: the payload carries the id; the text
/// states the deletion, or the dry-run plan.
fn delete_token_result(id: u64, dry_run: bool, plan: Option<Vec<String>>) -> CommandOutput {
    let payload = json!({
        "id": id,
    });
    let result_line = if dry_run {
        format!("dry-run: would delete token {id}")
    } else {
        format!("deleted token {id}")
    };
    mutation_result(payload, format!("token: {id}"), result_line, dry_run, plan)
}

/// The `delete-package` result: the payload carries `force`,
/// `bypass_devel_guard` and the message; the text carries the
/// force and the bypass too, in the result line — the dry-run
/// plan names the force, the bypass and a truncated message. The
/// message is long free text, so the result line leaves it out and
/// it rides the payload only, like the delete-project comment.
fn delete_package_result(
    project: &str,
    package: &str,
    options: &DeletePackageOptions,
    bypass: DevelGuardBypass,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "package": package,
        "force": options.force,
        "bypass_devel_guard": bypass.bypasses(),
        "message": options.message,
    });
    let mut parts: Vec<&str> = Vec::new();
    if options.force {
        parts.push("force");
    }
    if bypass.bypasses() {
        parts.push("bypass-devel-guard");
    }
    let suffix = if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    };
    let result_line = if dry_run {
        format!("dry-run: would delete package {package} from project {project}{suffix}")
    } else {
        format!("deleted package {package} from project {project}{suffix}")
    };
    mutation_result(
        payload,
        format!("project: {project} package: {package}"),
        result_line,
        dry_run,
        plan,
    )
}

/// The `delete-link` result: the payload carries the coordinates and the bypass; the text states the deletion — or the dry-run plan — with the bypass in the result line.
fn delete_link_result(
    project: &str,
    package: &str,
    bypass: DevelGuardBypass,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "package": package,
        "bypass_devel_guard": bypass.bypasses(),
    });
    let suffix = plan_bypass_suffix(bypass);
    let result_line = if dry_run {
        format!("dry-run: would delete link of package {package} from project {project}{suffix}")
    } else {
        format!("deleted link of package {package} from project {project}{suffix}")
    };
    mutation_result(
        payload,
        format!("project: {project} package: {package}"),
        result_line,
        dry_run,
        plan,
    )
}

/// The `delete-file` result: the payload carries the coordinates and the bypass; the text states the deletion — or the dry-run plan — with the bypass in the result line.
fn delete_file_result(
    project: &str,
    package: &str,
    file: &str,
    bypass: DevelGuardBypass,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "package": package,
        "file": file,
        "bypass_devel_guard": bypass.bypasses(),
    });
    let suffix = plan_bypass_suffix(bypass);
    let result_line = if dry_run {
        format!(
            "dry-run: would delete file {file} from package {package} in project {project}{suffix}"
        )
    } else {
        format!("deleted file {file} from package {package} in project {project}{suffix}")
    };
    mutation_result(
        payload,
        format!("project: {project} package: {package} file: {file}"),
        result_line,
        dry_run,
        plan,
    )
}

/// A project meta with only the name set: the base the flags
/// merge onto in dry-run, where no server is read.
fn empty_project_meta(project: &str) -> ProjectMeta {
    ProjectMeta {
        name: project.to_string(),
        kind: None,
        title: None,
        description: None,
        url: None,
        scmsync: None,
        devel: None,
        persons: vec![],
        groups: vec![],
        repositories: vec![],
        maintenance: vec![],
    }
}

/// A package meta with only the name and project set: the base the
/// flags merge onto in dry-run, where no server is read.
fn empty_package_meta(project: &str, package: &str) -> PackageMeta {
    PackageMeta {
        name: package.to_string(),
        project: project.to_string(),
        title: None,
        description: None,
        url: None,
        scmsync: None,
        releasename: None,
        devel: None,
        persons: vec![],
        groups: vec![],
        build: vec![],
    }
}

/// The detail of a meta parse error without the server-response
/// prefix it was written for: a file is not a response, so the
/// file errors name the file and keep only the detail.
fn meta_parse_detail(context: &str) -> &str {
    context
        .strip_prefix("unexpected OBS project meta response: ")
        .or_else(|| context.strip_prefix("unexpected OBS package meta response: "))
        .or_else(|| context.strip_prefix("unexpected OBS meta response: "))
        .or_else(|| context.strip_prefix("unexpected OBS response: "))
        .unwrap_or(context)
}

/// Read a project meta file: the typed JSON `remote project-meta`
/// emits, or — as a legacy format — an OBS XML `<project>`
/// document. The format is sniffed on the first non-whitespace
/// character: `{` is JSON, anything else is XML. A missing or
/// unreadable file, or a file that is neither, is an input error
/// naming the file.
pub(crate) fn read_project_meta_file(path: &PathBuf) -> Result<ProjectMeta, GeectlError> {
    let text = read_local_file_text(path)?;
    let meta = if text.trim_start().starts_with('{') {
        // A package document names its project: the typed parse
        // would reject it on the unknown "project" field, which reads
        // as a malformed project file — name the kind mismatch.
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&text)
            && obj.contains_key("project")
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "cannot parse meta file {}: the file holds package meta, not project meta",
                    path.display()
                ),
            ));
        }
        project_meta_from_json(&text).map_err(|err| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!("cannot parse meta file {}: {}", path.display(), err.context),
            )
        })?
    } else {
        let meta = parse_project_meta(&text).map_err(|err| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "cannot parse meta file {}: {}",
                    path.display(),
                    meta_parse_detail(&err.context),
                ),
            )
        })?;
        // The parse reads roles leniently, as for a server response:
        // a role-less element is skipped there, so the file check runs
        // here, on the file text, and names the file.
        validate_meta_file_grantees(&text).map_err(|err| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!("cannot parse meta file {}: {}", path.display(), err.context),
            )
        })?;
        meta
    };
    // Kind, maintenance, devel, URL, and scmsync are not validated at read: the file is the desired state and the write judges only what changes.
    Ok(meta)
}

/// Read a package meta file: the typed JSON `remote package-meta`
/// emits, or — as a legacy format — an OBS XML `<package>`
/// document. The format is sniffed on the first non-whitespace
/// character: `{` is JSON, anything else is XML. A missing or
/// unreadable file, or a file that is neither, is an input error
/// naming the file.
pub(crate) fn read_package_meta_file(path: &PathBuf) -> Result<PackageMeta, GeectlError> {
    let text = read_local_file_text(path)?;
    if text.trim_start().starts_with('{') {
        // A project document carries repositories: the typed parse
        // would fail it on the missing "project" field, which reads
        // as a malformed package file — name the kind mismatch.
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&text)
            && obj.contains_key("repositories")
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "cannot parse meta file {}: the file holds project meta, not package meta",
                    path.display()
                ),
            ));
        }
        return package_meta_from_json(&text).map_err(|err| {
            GeectlError::new(
                ErrorKind::InvalidInput,
                format!("cannot parse meta file {}: {}", path.display(), err.context),
            )
        });
    }
    let meta = parse_package_meta(&text).map_err(|err| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "cannot parse meta file {}: {}",
                path.display(),
                meta_parse_detail(&err.context),
            ),
        )
    })?;
    // The parse reads roles leniently, as for a server response:
    // a role-less element is skipped there, so the file check runs
    // here, on the file text, and names the file.
    validate_meta_file_grantees(&text).map_err(|err| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("cannot parse meta file {}: {}", path.display(), err.context),
        )
    })?;
    Ok(meta)
}

// ---------------------------------------------------------------------
// Typed-JSON meta documents: the shape `remote project-meta` /
// `remote package-meta` emits, parsed strictly so a get
// round-trips into a whole-file set. Unknown fields are rejected
// — a typo'd field must not silently drop data — and a missing or
// mistyped field is an input error. For optional fields and lists,
// a missing field and an explicit null mean the same thing:
// absent.
// ---------------------------------------------------------------------

fn json_meta_error(message: String) -> GeectlError {
    GeectlError::new(ErrorKind::InvalidInput, message)
}

fn json_object<'a>(value: &'a Value, what: &str) -> Result<&'a Map<String, Value>, GeectlError> {
    value
        .as_object()
        .ok_or_else(|| json_meta_error(format!("{what} JSON must be an object")))
}

fn json_check_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
    what: &str,
) -> Result<(), GeectlError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_meta_error(format!(
                "{what} JSON has unknown field {key:?}"
            )));
        }
    }
    Ok(())
}

/// A required string field, read with the attribute blank rule (`xml_attr_blank`), matching `tag_attr` on the XML side: every required field here is attribute-mapped, so an NBSP value fails as blank instead of passing the parse and failing the write.
fn json_required_attr_string(
    obj: &Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<String, GeectlError> {
    match obj.get(field) {
        Some(Value::String(value)) if !xml_attr_blank(value) => Ok(value.clone()),
        Some(Value::String(_)) => Err(json_meta_error(format!(
            "{what} JSON field {field:?} must not be blank"
        ))),
        Some(_) => Err(json_meta_error(format!(
            "{what} JSON field {field:?} must be a string"
        ))),
        None => Err(json_meta_error(format!(
            "{what} JSON field {field:?} is required"
        ))),
    }
}

/// The optional string field: a blank value reads as absent by the element-content rule; attribute-mapped fields use [`json_optional_attr_string`] instead — one blank rule per field kind, on both sides.
fn json_optional_string(
    obj: &Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<Option<String>, GeectlError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if xml_content_blank(value) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(json_meta_error(format!(
            "{what} JSON field {field:?} must be a string or null"
        ))),
    }
}

/// The attribute-mapped twin of [`json_optional_string`]: a blank value reads as absent by the attribute rule (`xml_attr_blank`), matching `xml_attr_non_blank` on the XML side.
fn json_optional_attr_string(
    obj: &Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<Option<String>, GeectlError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if xml_attr_blank(value) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(json_meta_error(format!(
            "{what} JSON field {field:?} must be a string or null"
        ))),
    }
}

/// Refuse a blank value for any of the named fields: a blank is a misspelling of absent, refused on the raw value — the attribute reader would read it as absent instead, so a scoped value would silently broaden. One rule for every attribute-mapped field, on both sides.
fn json_reject_blank_fields(
    obj: &Map<String, Value>,
    fields: &[&str],
    what: &str,
) -> Result<(), GeectlError> {
    for field in fields {
        if let Some(Value::String(value)) = obj.get(*field)
            && xml_attr_blank(value)
        {
            return Err(json_meta_error(format!(
                "{what} JSON field {field:?} must not be blank"
            )));
        }
    }
    Ok(())
}

fn json_array_field<'a>(
    obj: &'a Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<Option<&'a Vec<Value>>, GeectlError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => Ok(Some(items)),
        Some(_) => Err(json_meta_error(format!(
            "{what} JSON field {field:?} must be an array"
        ))),
    }
}

/// The element-mapped twin of [`json_attr_string_list`]: entries read with the element-content rule, matching the `<arch>` reads; a blank entry is refused, not dropped.
fn json_string_list(
    obj: &Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<Vec<String>, GeectlError> {
    let Some(items) = json_array_field(obj, field, what)? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in items {
        match item {
            Value::String(value) if !xml_content_blank(value) => out.push(value.clone()),
            Value::String(_) => {
                return Err(json_meta_error(format!(
                    "{what} JSON field {field:?} must not be blank"
                )));
            }
            _ => {
                return Err(json_meta_error(format!(
                    "{what} JSON field {field:?} must be an array of strings"
                )));
            }
        }
    }
    Ok(out)
}

/// The attribute-mapped twin of [`json_string_list`]: entries read with the attribute rule, matching the `<maintains project="..."/>` reads; a blank entry is refused.
fn json_attr_string_list(
    obj: &Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<Vec<String>, GeectlError> {
    let Some(items) = json_array_field(obj, field, what)? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in items {
        match item {
            Value::String(value) if !xml_attr_blank(value) => out.push(value.clone()),
            Value::String(_) => {
                return Err(json_meta_error(format!(
                    "{what} JSON field {field:?} must not be blank"
                )));
            }
            _ => {
                return Err(json_meta_error(format!(
                    "{what} JSON field {field:?} must be an array of strings"
                )));
            }
        }
    }
    Ok(out)
}

fn json_named_role(value: &Value, what: &str) -> Result<NamedRole, GeectlError> {
    let obj = json_object(value, what)?;
    json_check_keys(obj, &["name", "role", "email"], what)?;
    let name = json_required_attr_string(obj, "name", what)?;
    let role = json_required_attr_string(obj, "role", what)?;
    // The XML file path validates names before any write, and
    // the JSON path must not let an invalid name reach the PUT. The
    // role value is not judged here: only the write can tell a
    // retained role from a changed one, so `validate_changed_roles`
    // judges the roles a set actually changes. A person is an OBS login,
    // against the server's format; a group keeps the OBS name shape.
    let kind = if what == "person" {
        RoleKind::Person
    } else {
        RoleKind::Group
    };
    let valid = valid_role_name(kind, &name);
    if !valid {
        return Err(json_meta_error(format!(
            "invalid OBS {what} name: {name:?}"
        )));
    }
    // OBS meta carries no email on a role: the XML writer never
    // persists one, so a JSON file carrying one is not a faithful
    // typed-meta document.
    json_reject_blank_fields(obj, &["email"], what)?;
    if json_optional_attr_string(obj, "email", what)?.is_some() {
        return Err(json_meta_error(format!(
            "{what} JSON field \"email\" is not part of OBS meta and is never persisted; remove it"
        )));
    }
    Ok(NamedRole {
        name,
        role,
        email: None,
        realname: None,
    })
}

fn json_named_roles(
    obj: &Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<Vec<NamedRole>, GeectlError> {
    let Some(items) = json_array_field(obj, field, what)? else {
        return Ok(Vec::new());
    };
    items
        .iter()
        .map(|item| json_named_role(item, what))
        .collect()
}

/// Two strings in one object: a repository path or host system
/// (`project` + `repository`), or a package devel pair (`project`
/// + `package`).
fn json_string_pair(
    value: &Value,
    first: &str,
    second: &str,
    what: &str,
) -> Result<(String, String), GeectlError> {
    let obj = json_object(value, what)?;
    json_check_keys(obj, &[first, second], what)?;
    Ok((
        json_required_attr_string(obj, first, what)?,
        json_required_attr_string(obj, second, what)?,
    ))
}

fn json_download_master(value: &Value) -> Result<DownloadMaster, GeectlError> {
    let what = "download master";
    let obj = json_object(value, what)?;
    json_check_keys(obj, &["url", "sslfingerprint"], what)?;
    Ok(DownloadMaster {
        url: json_required_attr_string(obj, "url", what)?,
        sslfingerprint: json_optional_attr_string(obj, "sslfingerprint", what)?,
    })
}

fn json_download(value: &Value) -> Result<RepositoryDownload, GeectlError> {
    let what = "download";
    let obj = json_object(value, what)?;
    json_check_keys(
        obj,
        &["arch", "url", "repotype", "archfilter", "pubkey", "master"],
        what,
    )?;
    let master = match obj.get("master") {
        None | Some(Value::Null) => None,
        Some(value) => Some(json_download_master(value)?),
    };
    json_reject_blank_fields(obj, &["arch", "repotype"], what)?;
    let arch = json_optional_attr_string(obj, "arch", what)?;
    let repotype = json_optional_attr_string(obj, "repotype", what)?;
    // A repotype outside the server's enumeration parses: the write judges only changed groups, so a held value round-trips instead of failing at parse.
    Ok(RepositoryDownload {
        arch,
        url: json_required_attr_string(obj, "url", what)?,
        repotype,
        archfilter: json_optional_attr_string(obj, "archfilter", what)?,
        pubkey: json_optional_attr_string(obj, "pubkey", what)?,
        master,
    })
}

fn json_release_target(value: &Value) -> Result<ReleaseTarget, GeectlError> {
    let what = "release target";
    let obj = json_object(value, what)?;
    json_check_keys(obj, &["project", "repository", "trigger"], what)?;
    Ok(ReleaseTarget {
        project: json_required_attr_string(obj, "project", what)?,
        repository: json_required_attr_string(obj, "repository", what)?,
        trigger: json_optional_attr_string(obj, "trigger", what)?,
    })
}

fn json_repository(value: &Value) -> Result<Repository, GeectlError> {
    let what = "repository";
    let obj = json_object(value, what)?;
    json_check_keys(
        obj,
        &[
            "name",
            "arch",
            "paths",
            "rebuild",
            "block",
            "linkedbuild",
            "downloads",
            "release_targets",
            "hostsystem",
        ],
        what,
    )?;
    let mut paths = Vec::new();
    if let Some(items) = json_array_field(obj, "paths", what)? {
        for item in items {
            paths.push(json_string_pair(
                item,
                "project",
                "repository",
                "repository path",
            )?);
        }
    }
    let mut downloads = Vec::new();
    if let Some(items) = json_array_field(obj, "downloads", what)? {
        for item in items {
            downloads.push(json_download(item)?);
        }
    }
    let mut release_targets = Vec::new();
    if let Some(items) = json_array_field(obj, "release_targets", what)? {
        for item in items {
            release_targets.push(json_release_target(item)?);
        }
    }
    let mut hostsystem = Vec::new();
    if let Some(items) = json_array_field(obj, "hostsystem", what)? {
        for item in items {
            hostsystem.push(json_string_pair(
                item,
                "project",
                "repository",
                "repository hostsystem",
            )?);
        }
    }
    let repository = Repository {
        name: json_required_attr_string(obj, "name", what)?,
        arch: json_string_list(obj, "arch", what)?,
        paths,
        rebuild: json_optional_attr_string(obj, "rebuild", what)?,
        block: json_optional_attr_string(obj, "block", what)?,
        linkedbuild: json_optional_attr_string(obj, "linkedbuild", what)?,
        downloads,
        release_targets,
        hostsystem,
    };
    Ok(repository)
}

fn json_repositories(obj: &Map<String, Value>) -> Result<Vec<Repository>, GeectlError> {
    let Some(items) = json_array_field(obj, "repositories", "project meta")? else {
        return Ok(Vec::new());
    };
    items.iter().map(json_repository).collect()
}

/// Parse a project meta from the typed JSON `remote project-meta`
/// emits: the same field names and shapes, so a get round-trips
/// into a whole-file set.
fn project_meta_from_json(text: &str) -> Result<ProjectMeta, GeectlError> {
    let value: Value = serde_json::from_str(text)
        .map_err(|err| json_meta_error(format!("project meta JSON is not valid JSON: {err}")))?;
    let what = "project meta";
    let obj = json_object(&value, what)?;
    json_check_keys(
        obj,
        &[
            "name",
            "kind",
            "title",
            "description",
            "url",
            "scmsync",
            "devel",
            "persons",
            "groups",
            "repositories",
            "maintenance",
        ],
        what,
    )?;
    // URL and scmsync are not validated here: only a value the write would change is judged, so a legacy held value round-trips through a byte-identical file.
    let url = json_optional_string(obj, "url", what)?;
    let scmsync = json_optional_string(obj, "scmsync", what)?;
    let devel = json_optional_attr_string(obj, "devel", what)?;
    let meta = ProjectMeta {
        name: json_required_attr_string(obj, "name", what)?,
        kind: json_optional_attr_string(obj, "kind", what)?,
        title: json_optional_string(obj, "title", what)?,
        description: json_optional_string(obj, "description", what)?,
        url,
        scmsync,
        devel,
        persons: json_named_roles(obj, "persons", "person")?,
        groups: json_named_roles(obj, "groups", "group")?,
        repositories: json_repositories(obj)?,
        maintenance: json_attr_string_list(obj, "maintenance", what)?,
    };
    // The kind is not validated here: only a kind the write would
    // change is judged, behind the comparison in the write path.
    Ok(meta.canonicalize())
}

fn json_build_flag(value: &Value) -> Result<BuildFlag, GeectlError> {
    let what = "build flag";
    let obj = json_object(value, what)?;
    json_check_keys(obj, &["enabled", "repository", "arch"], what)?;
    let enabled = match obj.get("enabled") {
        Some(Value::Bool(enabled)) => *enabled,
        _ => {
            return Err(json_meta_error(format!(
                "{what} JSON field \"enabled\" is required and must be a boolean"
            )));
        }
    };
    // The XML side rejects a blank repository/arch on a flag for the same reason, and without this a scoped flag would read as a global one. A non-blank scope is judged by the write, which validates only changed flags.
    json_reject_blank_fields(obj, &["repository", "arch"], what)?;
    let repository = json_optional_attr_string(obj, "repository", what)?;
    let arch = json_optional_attr_string(obj, "arch", what)?;
    Ok(BuildFlag {
        enabled,
        repository,
        arch,
    })
}

fn json_build_flags(obj: &Map<String, Value>) -> Result<Vec<BuildFlag>, GeectlError> {
    let Some(items) = json_array_field(obj, "build", "package meta")? else {
        return Ok(Vec::new());
    };
    items.iter().map(json_build_flag).collect()
}

/// Parse a package meta from the typed JSON `remote package-meta`
/// emits: the same field names and shapes, so a get round-trips
/// into a whole-file set.
fn package_meta_from_json(text: &str) -> Result<PackageMeta, GeectlError> {
    let value: Value = serde_json::from_str(text)
        .map_err(|err| json_meta_error(format!("package meta JSON is not valid JSON: {err}")))?;
    let what = "package meta";
    let obj = json_object(&value, what)?;
    json_check_keys(
        obj,
        &[
            "name",
            "project",
            "title",
            "description",
            "url",
            "scmsync",
            "releasename",
            "devel",
            "persons",
            "groups",
            "build",
        ],
        what,
    )?;
    let devel = match obj.get("devel") {
        None | Some(Value::Null) => None,
        Some(value) => Some(json_string_pair(
            value,
            "project",
            "package",
            "package devel",
        )?),
    };
    // URL, scmsync, and devel are not validated here: only a value the write would change is judged, so a legacy held value round-trips through a byte-identical file.
    let url = json_optional_string(obj, "url", what)?;
    let scmsync = json_optional_string(obj, "scmsync", what)?;
    Ok(PackageMeta {
        name: json_required_attr_string(obj, "name", what)?,
        project: json_required_attr_string(obj, "project", what)?,
        title: json_optional_string(obj, "title", what)?,
        description: json_optional_string(obj, "description", what)?,
        url,
        scmsync,
        releasename: json_optional_string(obj, "releasename", what)?,
        devel,
        persons: json_named_roles(obj, "persons", "person")?,
        groups: json_named_roles(obj, "groups", "group")?,
        build: json_build_flags(obj)?,
    })
}

/// The flags of a `set-project-meta` call: one optional value per
/// writable field, plus the parsed person changes. An absent field
/// flag keeps the current value.
struct ProjectMetaFlags {
    title: Option<String>,
    description: Option<String>,
    url: Option<String>,
    scmsync: Option<String>,
    devel_project: Option<String>,
    /// The project kind from `--kind`.
    kind: Option<String>,
    /// Grants from `--add-person`, parsed.
    add_person: Vec<RoleGrant>,
    /// Logins from `--remove-person`.
    remove_person: Vec<String>,
}

impl ProjectMetaFlags {
    /// True when any field flag is set: only then is the meta
    /// itself written (person flags write through the role calls).
    fn has_fields(&self) -> bool {
        self.title.is_some()
            || self.description.is_some()
            || self.url.is_some()
            || self.scmsync.is_some()
            || self.devel_project.is_some()
            || self.kind.is_some()
    }

    /// True when any person flag is set.
    fn has_person_changes(&self) -> bool {
        !self.add_person.is_empty() || !self.remove_person.is_empty()
    }
}

/// The flags of a `set-package-meta` call: one optional value per
/// writable field, plus the parsed person changes. An absent field
/// flag keeps the current value.
struct PackageMetaFlags {
    title: Option<String>,
    description: Option<String>,
    url: Option<String>,
    scmsync: Option<String>,
    releasename: Option<String>,
    devel_project: Option<String>,
    devel_package: Option<String>,
    /// Grants from `--add-person`, parsed.
    add_person: Vec<RoleGrant>,
    /// Logins from `--remove-person`.
    remove_person: Vec<String>,
}

impl PackageMetaFlags {
    /// True when any field flag is set: only then is the meta
    /// itself written (person flags write through the role calls).
    fn has_fields(&self) -> bool {
        self.title.is_some()
            || self.description.is_some()
            || self.url.is_some()
            || self.scmsync.is_some()
            || self.releasename.is_some()
            || self.devel_project.is_some()
            || self.devel_package.is_some()
    }

    /// True when any person flag is set.
    fn has_person_changes(&self) -> bool {
        !self.add_person.is_empty() || !self.remove_person.is_empty()
    }
}

/// Merge the given project-meta flags onto the current meta: a flag
/// replaces its field, an absent flag keeps the current value.
fn merge_project_meta(
    current: &ProjectMeta,
    flags: &ProjectMetaFlags,
) -> Result<ProjectMeta, GeectlError> {
    // Only the flag values are validated, and only when they would change the field: a flag naming the held value is a no-op.
    if let Some(url) = &flags.url
        && current.url.as_deref() != Some(url.as_str())
    {
        validate_meta_url(url)?;
    }
    if let Some(scmsync) = &flags.scmsync
        && current.scmsync.as_deref() != Some(scmsync.as_str())
    {
        validate_meta_scmsync(scmsync)?;
    }
    if let Some(devel) = &flags.devel_project
        && current.devel.as_deref() != Some(devel.as_str())
    {
        validate_meta_devel_project(devel)?;
    }
    let mut merged = current.clone();
    if let Some(title) = &flags.title {
        merged.title = Some(title.clone());
    }
    if let Some(description) = &flags.description {
        merged.description = Some(description.clone());
    }
    if let Some(url) = &flags.url {
        merged.url = Some(url.clone());
    }
    if let Some(scmsync) = &flags.scmsync {
        merged.scmsync = Some(scmsync.clone());
    }
    if let Some(devel) = &flags.devel_project {
        merged.devel = Some(devel.clone());
    }
    if let Some(kind) = &flags.kind {
        merged.kind = Some(kind.clone());
    }
    // Canonical form: a flag of --kind standard means "no kind" —
    // the server stores nothing — so the merge normalizes it away
    // and the result payload never echoes "standard".
    Ok(merged.canonicalize())
}

/// Merge the given package-meta flags onto the current meta: a flag
/// replaces its field, an absent flag keeps the current value. A
/// `--devel-project` without `--devel-package` keeps the current
/// devel package, or the package's own name when it has none. A
/// `--devel-package` without `--devel-project` keeps the current
/// devel project, and errors when the package has none — in dry-run
/// the current meta is unread, so the pair is an error there too.
fn merge_package_meta(
    current: &PackageMeta,
    flags: &PackageMetaFlags,
) -> Result<PackageMeta, GeectlError> {
    // Only the flag values are validated, like the project merge, and only when they would change the field.
    if let Some(url) = &flags.url
        && current.url.as_deref() != Some(url.as_str())
    {
        validate_meta_url(url)?;
    }
    if let Some(scmsync) = &flags.scmsync
        && current.scmsync.as_deref() != Some(scmsync.as_str())
    {
        validate_meta_scmsync(scmsync)?;
    }
    let mut merged = current.clone();
    if let Some(title) = &flags.title {
        merged.title = Some(title.clone());
    }
    if let Some(description) = &flags.description {
        merged.description = Some(description.clone());
    }
    if let Some(url) = &flags.url {
        merged.url = Some(url.clone());
    }
    if let Some(scmsync) = &flags.scmsync {
        merged.scmsync = Some(scmsync.clone());
    }
    if let Some(releasename) = &flags.releasename {
        merged.releasename = Some(releasename.clone());
    }
    match (&flags.devel_project, &flags.devel_package) {
        (Some(project), package) => {
            let package = match package {
                Some(package) => package.clone(),
                None => match &current.devel {
                    Some((_, package)) => package.clone(),
                    None => merged.name.clone(),
                },
            };
            merged.devel = Some((project.clone(), package));
        }
        (None, Some(package)) => {
            if let Some((project, _)) = &current.devel {
                merged.devel = Some((project.clone(), package.clone()));
            } else {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "--devel-package needs --devel-project or a devel project already set on the package",
                ));
            }
        }
        (None, None) => {}
    }
    // The write validates the whole devel pair when it differs, so the merge must too: judging the flagged halves independently lets a kept half the write would refuse slip through.
    if merged.devel != current.devel
        && let Some((project, package)) = &merged.devel
    {
        validate_meta_devel_project(project)?;
        validate_meta_devel_package(package)?;
    }
    Ok(merged)
}

/// The project-meta fields a `set-project-meta` call sets, as
/// `name: value` entries for the result line. An empty flag set is
/// an input error: a write with nothing to write is a no-op.
fn project_meta_fields(flags: &ProjectMetaFlags) -> Result<Vec<String>, GeectlError> {
    let mut fields = Vec::new();
    if let Some(title) = &flags.title {
        fields.push(format!("title: {title}"));
    }
    if let Some(description) = &flags.description {
        fields.push(format!("description: {description}"));
    }
    // A re-asserted stored value reaches this list unvalidated,
    // so the list redacts it: the fields render into the result
    // line and the payload, and a stored credential must not echo
    // there. The write itself uses the merged meta, not this list.
    if let Some(url) = &flags.url {
        fields.push(format!("url: {}", crate::url::sanitize_url_for_error(url)));
    }
    if let Some(scmsync) = &flags.scmsync {
        fields.push(format!(
            "scmsync: {}",
            crate::url::sanitize_url_for_error(scmsync)
        ));
    }
    if let Some(devel) = &flags.devel_project {
        fields.push(format!("devel-project: {devel}"));
    }
    if let Some(kind) = &flags.kind {
        fields.push(format!("kind: {kind}"));
    }
    for grant in &flags.add_person {
        fields.push(format!(
            "add-person: {}:{}",
            grant.person.as_deref().unwrap_or_default(),
            grant.role
        ));
    }
    for login in &flags.remove_person {
        fields.push(format!("remove-person: {login}"));
    }
    if fields.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "set-project-meta needs at least one of --from-file, --title, --description, --url, --scmsync, --devel-project, --kind, --add-person, --remove-person",
        ));
    }
    Ok(fields)
}

/// The package-meta fields a `set-package-meta` call sets, as
/// `name: value` entries for the result line. An empty flag set is
/// an input error: a write with nothing to write is a no-op.
fn package_meta_fields(flags: &PackageMetaFlags) -> Result<Vec<String>, GeectlError> {
    let mut fields = Vec::new();
    if let Some(title) = &flags.title {
        fields.push(format!("title: {title}"));
    }
    if let Some(description) = &flags.description {
        fields.push(format!("description: {description}"));
    }
    // A re-asserted stored value reaches this list unvalidated,
    // so the list redacts it: the fields render into the result
    // line and the payload, and a stored credential must not echo
    // there. The write itself uses the merged meta, not this list.
    if let Some(url) = &flags.url {
        fields.push(format!("url: {}", crate::url::sanitize_url_for_error(url)));
    }
    if let Some(scmsync) = &flags.scmsync {
        fields.push(format!(
            "scmsync: {}",
            crate::url::sanitize_url_for_error(scmsync)
        ));
    }
    if let Some(releasename) = &flags.releasename {
        fields.push(format!("releasename: {releasename}"));
    }
    if let Some(devel) = &flags.devel_project {
        fields.push(format!("devel-project: {devel}"));
    }
    if let Some(devel) = &flags.devel_package {
        fields.push(format!("devel-package: {devel}"));
    }
    for grant in &flags.add_person {
        fields.push(format!(
            "add-person: {}:{}",
            grant.person.as_deref().unwrap_or_default(),
            grant.role
        ));
    }
    for login in &flags.remove_person {
        fields.push(format!("remove-person: {login}"));
    }
    if fields.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "set-package-meta needs at least one of --from-file, --title, --description, --url, --scmsync, --releasename, --devel-project, --devel-package, --add-person, --remove-person",
        ));
    }
    Ok(fields)
}

/// Drop the null and empty-array keys from a meta payload: the
/// dry-run merge starts from the current meta, so the payload
/// carries the current values the flags leave untouched as well as
/// the flag-set fields — a dropped key is a field absent from the
/// would-be meta, not a cleared one.
fn dry_run_meta_payload(mut payload: Value) -> Value {
    if let Value::Object(map) = &mut payload {
        map.retain(|_, value| {
            !value.is_null() && !value.as_array().is_some_and(|items| items.is_empty())
        });
    }
    payload
}

/// The `set-project-meta` result: the payload carries the meta as
/// written; the text states the write, or in dry-run the skip when
/// the plan is a pure skip, else the planned write. In dry-run the
/// payload drops null and empty-array keys; the merge starts from
/// the current meta, so the payload carries the current values too.
/// An explicit `--kind` is the exception: the dry-run payload
/// retains the kind key when the flag was passed, so it matches the
/// live payload (`standard` reads as null in both). The `meta_plan`
/// is the slice the meta write itself recorded: the person changes
/// record into the same shared plan after it, so the full plan
/// would veto the meta skip with a would-do line about a grant.
/// The full plan still rides the payload and the text. A person-only
/// call records no meta slice, so the empty slice falls back to the
/// full plan: the headline reads the person operations' own outcome
/// — a pure-skip person plan headlines a skip, not a would-set.
/// Sanitize the URL fields of a set-meta result payload: the merged
/// meta can carry a stored credentialed URL the write did not change
/// — an unchanged value is never re-validated — so the report redacts
/// it at the render boundary instead of echoing the server-stored
/// credential. The stored value itself is untouched; only the report
/// is redacted. The fields list needs no treatment: it names the flag
/// values, and validation refuses a credentialed flag value before
/// any result is built.
fn sanitize_set_meta_payload(payload: &mut Value) {
    if let Value::Object(map) = payload {
        for key in ["url", "scmsync"] {
            if let Some(Value::String(value)) = map.get_mut(key) {
                *value = crate::url::sanitize_url_for_error(value);
            }
        }
    }
}

fn set_project_meta_result(
    meta: &ProjectMeta,
    fields: &[String],
    dry_run: bool,
    plan: Option<Vec<String>>,
    meta_plan: Option<Vec<String>>,
) -> CommandOutput {
    let result_line = if dry_run {
        // A person-only call records no meta slice: the meta write
        // never ran, so the empty slice never triggers the skip
        // line. The headline reads the person operations' own
        // outcome from the full plan instead.
        // The meta slice's skip headlines only when the full plan
        // carries no would-do: the person changes record into the
        // same shared plan after the meta write, so a grant
        // would-do vetoes the meta skip instead of hiding behind it.
        let skip = if dry_run_would_change(&plan) {
            None
        } else {
            dry_run_skip_result_line(&meta_plan).or_else(|| {
                meta_plan
                    .as_ref()
                    .filter(|slice| slice.is_empty())
                    .and_then(|_| dry_run_skip_result_line(&plan))
            })
        };
        if let Some(skip) = skip {
            skip
        } else {
            format!(
                "dry-run: would set project meta of {} ({})",
                meta.name,
                fields.join("; ")
            )
        }
    } else {
        format!("set project meta of {} ({})", meta.name, fields.join("; "))
    };
    let mut payload = if dry_run {
        let mut payload = dry_run_meta_payload(project_meta_json(meta));
        // An explicit --kind survives the null-drop above: the flag
        // was passed, so the payload carries the kind even when it
        // reads as null (an explicit `standard`), like the live
        // payload — a dry run must not hide a field the user set.
        if fields.iter().any(|field| field.starts_with("kind: "))
            && let Value::Object(map) = &mut payload
        {
            map.entry("kind").or_insert(Value::Null);
        }
        payload
    } else {
        project_meta_json(meta)
    };
    sanitize_set_meta_payload(&mut payload);
    mutation_result(
        payload,
        format!("project: {}", meta.name),
        result_line,
        dry_run,
        plan,
    )
}

/// The `set-package-meta` result: the payload carries the meta as
/// written and the devel-guard bypass; the text states the write, or
/// in dry-run the skip when the plan is a pure skip, else the planned
/// write, with the bypass in the result line. In dry-run the
/// payload drops null and empty-array keys; the merge starts from
/// the current meta, so the payload carries the current values too.
/// The `meta_plan` is the slice the meta write itself recorded:
/// the person changes record into the same shared plan after it,
/// so the full plan would veto the meta skip with a would-do line
/// about a grant. The full plan still rides the payload and the text.
/// A person-only call records no meta slice, so the empty slice
/// falls back to the full plan: the headline reads the person
/// operations' own outcome — a pure-skip person plan headlines a
/// skip, not a would-set.
fn set_package_meta_result(
    meta: &PackageMeta,
    fields: &[String],
    bypass: DevelGuardBypass,
    dry_run: bool,
    plan: Option<Vec<String>>,
    meta_plan: Option<Vec<String>>,
) -> CommandOutput {
    let suffix = plan_bypass_suffix(bypass);
    let result_line = if dry_run {
        // A person-only call records no meta slice: the meta write
        // never ran, so the empty slice never triggers the skip
        // line. The headline reads the person operations' own
        // outcome from the full plan instead.
        // The meta slice's skip headlines only when the full plan
        // carries no would-do: the person changes record into the
        // same shared plan after the meta write, so a grant
        // would-do vetoes the meta skip instead of hiding behind it.
        let skip = if dry_run_would_change(&plan) {
            None
        } else {
            dry_run_skip_result_line(&meta_plan).or_else(|| {
                meta_plan
                    .as_ref()
                    .filter(|slice| slice.is_empty())
                    .and_then(|_| dry_run_skip_result_line(&plan))
            })
        };
        if let Some(skip) = skip {
            skip
        } else {
            format!(
                "dry-run: would set package meta of {}/{} ({}){suffix}",
                meta.project,
                meta.name,
                fields.join("; ")
            )
        }
    } else {
        format!(
            "set package meta of {}/{} ({}){suffix}",
            meta.project,
            meta.name,
            fields.join("; ")
        )
    };
    let mut payload = if dry_run {
        dry_run_meta_payload(package_meta_json(meta))
    } else {
        package_meta_json(meta)
    };
    if let Value::Object(map) = &mut payload {
        map.insert("bypass_devel_guard".to_string(), json!(bypass.bypasses()));
    }
    sanitize_set_meta_payload(&mut payload);
    mutation_result(
        payload,
        format!("project: {} package: {}", meta.project, meta.name),
        result_line,
        dry_run,
        plan,
    )
}

/// The `update-package-meta-from-spec` result: the payload carries
/// the coordinates, the spec file when named, and the devel-guard
/// bypass; the text states the update, or in dry-run the skip when
/// the plan is a pure skip, else the planned update, with the bypass
/// in the result line.
fn update_package_meta_from_spec_result(
    project: &str,
    package: &str,
    spec: &Option<String>,
    bypass: DevelGuardBypass,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "package": package,
        "spec": spec,
        "bypass_devel_guard": bypass.bypasses(),
    });
    let source = match spec {
        Some(spec) => format!("spec {spec}"),
        None => "the spec file".to_string(),
    };
    let suffix = plan_bypass_suffix(bypass);
    let result_line = if dry_run {
        if let Some(skip) = dry_run_skip_result_line(&plan) {
            skip
        } else {
            format!(
                "dry-run: would update package meta of {project}/{package} from {source}{suffix}"
            )
        }
    } else {
        format!("updated package meta of {project}/{package} from {source}{suffix}")
    };
    mutation_result(
        payload,
        format!("project: {project} package: {package}"),
        result_line,
        dry_run,
        plan,
    )
}

/// The `delete-project` result: the payload carries the options
/// and the comment; the text carries the options and leaves the
/// comment to the payload (a message, not an identifier).
fn delete_project_result(
    project: &str,
    options: &DeleteProjectOptions,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "recursive": options.recursive,
        "force": options.force,
        "comment": options.comment,
    });
    let mut parts: Vec<&str> = Vec::new();
    if options.recursive {
        parts.push("recursive");
    }
    if options.force {
        parts.push("force");
    }
    let suffix = if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    };
    let result_line = if dry_run {
        format!("dry-run: would delete project {project}{suffix}")
    } else {
        format!("deleted project {project}{suffix}")
    };
    mutation_result(
        payload,
        format!("project: {project}"),
        result_line,
        dry_run,
        plan,
    )
}

/// The `undelete-package` result: the payload carries the
/// coordinates and the devel-guard bypass; the text carries them
/// too, in the header and the result line, with the bypass in the
/// result line — like `delete_package_result`.
fn undelete_package_result(
    project: &str,
    package: &str,
    bypass: DevelGuardBypass,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "package": package,
        "bypass_devel_guard": bypass.bypasses(),
    });
    let suffix = plan_bypass_suffix(bypass);
    let result_line = if dry_run {
        format!("dry-run: would restore deleted package {package} in project {project}{suffix}")
    } else {
        format!("restored deleted package {package} in project {project}{suffix}")
    };
    mutation_result(
        payload,
        format!("project: {project} package: {package}"),
        result_line,
        dry_run,
        plan,
    )
}

/// The `undelete-project` result: the payload carries the project;
/// the text carries it too, in the header and the result line.
fn undelete_project_result(
    project: &str,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "project": project,
    });
    let result_line = if dry_run {
        format!("dry-run: would restore deleted project {project}")
    } else {
        format!("restored deleted project {project}")
    };
    mutation_result(
        payload,
        format!("project: {project}"),
        result_line,
        dry_run,
        plan,
    )
}

/// Parse `--repository-map SOURCE=TARGET` values into
/// `(source, target)` pairs: the two sides split on the first `=`.
/// A value with no `=`, or an empty side, is an input error naming
/// the expected form.
fn parse_repository_map(mappings: &[String]) -> Result<Vec<(String, String)>, GeectlError> {
    mappings
        .iter()
        .map(|mapping| match mapping.split_once('=') {
            Some((source, target)) if !source.is_empty() && !target.is_empty() => {
                Ok((source.to_string(), target.to_string()))
            }
            _ => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid repository mapping {mapping:?}: expected SOURCE=TARGET"),
            )),
        })
        .collect()
}

/// The `aggregate-package` result: the payload carries the source,
/// the target, and the options; the text carries them too, in the
/// header and the result line.
fn aggregate_package_result(
    source_project: &str,
    source_package: &str,
    target_project: &str,
    target_package: &str,
    options: &AggregateOptions,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "source_project": source_project,
        "source_package": source_package,
        "target_project": target_project,
        "target_package": target_package,
        "repository_map": options
            .repository_map
            .iter()
            .map(|(source, target)| json!({
                "source": source,
                "target": target,
            }))
            .collect::<Vec<_>>(),
        "no_sources": options.no_sources,
        "disable_publish": options.disable_publish,
        "bypass_devel_guard": options.force.bypasses(),
    });
    let suffix = aggregate_option_suffix(options);
    let result_line = if dry_run {
        format!(
            "dry-run: would aggregate package {source_project}/{source_package} into {target_project}/{target_package}{suffix}"
        )
    } else {
        format!(
            "aggregated package {source_project}/{source_package} into {target_project}/{target_package}{suffix}"
        )
    };
    mutation_result(
        payload,
        format!(
            "source: {source_project}/{source_package} target: {target_project}/{target_package}"
        ),
        result_line,
        dry_run,
        plan,
    )
}

/// The `release-package` result: the payload carries the options;
/// the text carries them too, in the result line.
fn release_package_result(
    project: &str,
    package: &str,
    options: &ReleaseOptions,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "package": package,
        "repository": options.repository,
        "architecture": options.architecture,
        "target_project": options.target_project,
        "target_repository": options.target_repository,
        "set_release": options.set_release,
        "no_delay": options.no_delay,
    });
    let suffix = release_option_suffix(options);
    let result_line = if dry_run {
        format!("dry-run: would release package {package} in project {project}{suffix}")
    } else {
        format!("released package {package} in project {project}{suffix}")
    };
    mutation_result(
        payload,
        format!("project: {project} package: {package}"),
        result_line,
        dry_run,
        plan,
    )
}

/// The `release-project` result: the payload carries the options;
/// the text carries them too, in the result line.
fn release_project_result(
    project: &str,
    options: &ReleaseOptions,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "repository": options.repository,
        "architecture": options.architecture,
        "target_project": options.target_project,
        "target_repository": options.target_repository,
        "set_release": options.set_release,
        "no_delay": options.no_delay,
    });
    let suffix = release_option_suffix(options);
    let result_line = if dry_run {
        format!("dry-run: would release project {project}{suffix}")
    } else {
        format!("released project {project}{suffix}")
    };
    mutation_result(
        payload,
        format!("project: {project}"),
        result_line,
        dry_run,
        plan,
    )
}

/// The `lock` result: the payload carries the scope and the
/// message; the text carries the scope and leaves the message to
/// the payload (a message, not an identifier).
fn lock_result(
    project: &str,
    package: Option<&str>,
    message: Option<&str>,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let (header, scope) = match package {
        Some(package) => (
            format!("project: {project} package: {package}"),
            format!("package {package} in project {project}"),
        ),
        None => (format!("project: {project}"), format!("project {project}")),
    };
    let result_line = if dry_run {
        format!("dry-run: would lock {scope}")
    } else {
        format!("locked {scope}")
    };
    mutation_result(
        json!({
            "project": project,
            "package": package,
            "message": message,
        }),
        header,
        result_line,
        dry_run,
        plan,
    )
}

/// The `unlock` result: the payload carries the scope and
/// the message; the text carries the scope and leaves the message
/// to the payload (a message, not an identifier).
fn unlock_result(
    project: &str,
    package: Option<&str>,
    message: &str,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let (header, scope) = match package {
        Some(package) => (
            format!("project: {project} package: {package}"),
            format!("package {package} in project {project}"),
        ),
        None => (format!("project: {project}"), format!("project {project}")),
    };
    let result_line = if dry_run {
        format!("dry-run: would unlock {scope}")
    } else {
        format!("unlocked {scope}")
    };
    mutation_result(
        json!({
            "project": project,
            "package": package,
            "message": message,
        }),
        header,
        result_line,
        dry_run,
        plan,
    )
}

/// The `add-channels` result: the payload carries the scope and
/// the mode; the text carries them too, in the result line.
fn add_channels_result(
    project: &str,
    package: Option<&str>,
    options: &AddChannelsOptions,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let (header, scope) = match package {
        Some(package) => (
            format!("project: {project} package: {package}"),
            format!("package {package} in project {project}"),
        ),
        None => (format!("project: {project}"), format!("project {project}")),
    };
    let suffix = add_channels_option_suffix(options);
    let result_line = if dry_run {
        format!("dry-run: would add channels to {scope}{suffix}")
    } else {
        format!("added channels to {scope}{suffix}")
    };
    mutation_result(
        json!({
            "project": project,
            "package": package,
            "enable_all": options.enable_all,
            "skip_disabled": options.skip_disabled,
        }),
        header,
        result_line,
        dry_run,
        plan,
    )
}

/// The `add-containers` result: the payload carries the scope
/// and the flag; the text carries them too, in the result line.
fn add_containers_result(
    project: &str,
    package: &str,
    options: &AddContainersOptions,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let header = format!("project: {project} package: {package}");
    let suffix = if options.extend_package_names {
        " (extend package names)"
    } else {
        ""
    };
    let result_line = if dry_run {
        format!("dry-run: would add containers to package {package} in project {project}{suffix}")
    } else {
        format!("added containers to package {package} in project {project}{suffix}")
    };
    mutation_result(
        json!({
            "project": project,
            "package": package,
            "extend_package_names": options.extend_package_names,
        }),
        header,
        result_line,
        dry_run,
        plan,
    )
}

fn list_packages_result(
    project: &str,
    packages: Vec<String>,
) -> Result<CommandOutput, GeectlError> {
    packages_result("project", "project", project, packages)
}

fn devel_packages_result(
    devel_project: &str,
    packages: Vec<String>,
) -> Result<CommandOutput, GeectlError> {
    packages_result("devel_project", "devel-project", devel_project, packages)
}

/// One body for both package-list renderings: the payload carries
/// the project under `key`, the text a `{label}:` header over the
/// name table.
fn packages_result(
    key: &str,
    label: &str,
    project: &str,
    packages: Vec<String>,
) -> Result<CommandOutput, GeectlError> {
    let mut payload = serde_json::Map::new();
    payload.insert(key.to_string(), json!(project));
    payload.insert("packages".to_string(), json!(packages));
    Ok(CommandOutput::new(
        Value::Object(payload),
        with_header(
            &format!("{label}: {project}"),
            render_package_names(&packages)?,
        ),
    ))
}

fn render_package_names(packages: &[String]) -> Result<String, GeectlError> {
    if packages.is_empty() {
        return Ok("no packages".to_string());
    }
    let rows: Vec<Vec<String>> = packages.iter().map(|name| vec![name.clone()]).collect();
    render_table(&["NAME"], &rows)
}

/// The top-level project names as a table. No coordinate header:
/// the query names no project, package, or term to echo, so the
/// table is the whole rendering.
fn render_project_names(projects: &[String]) -> Result<String, GeectlError> {
    if projects.is_empty() {
        return Ok("no projects".to_string());
    }
    let rows: Vec<Vec<String>> = projects.iter().map(|name| vec![name.clone()]).collect();
    render_table(&["NAME"], &rows)
}

/// Parse `--path PROJECT/REPOSITORY` values into
/// `(project, repository)` pairs: the two sides split on the first
/// `/`. A value with no `/`, or an empty side, is an input error
/// naming the expected form.
fn parse_repo_paths(paths: &[String]) -> Result<Vec<(String, String)>, GeectlError> {
    paths
        .iter()
        .map(|path| match path.split_once('/') {
            Some((project, repository)) if !project.is_empty() && !repository.is_empty() => {
                Ok((project.to_string(), repository.to_string()))
            }
            _ => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid repository path {path:?}: expected PROJECT/REPOSITORY"),
            )),
        })
        .collect()
}

/// Parse `--add-person LOGIN:ROLE` values into role grants: the
/// two sides split on the first `:`. A value with no `:`, or an
/// empty side, is an input error naming the expected form. The
/// login is validated here, up front: a login is an OBS login name,
/// against the server's format, so a value whose login side is not
/// one fails as a login error,
/// not as a confusing role error for the text after the colon.
/// The role itself is validated by the library call, which runs
/// before the dry-run guard, so an invalid role fails in dry-run
/// too. Identical grants dedupe: a repeated `--add-person`
/// applies once.
fn parse_person_roles(values: &[String]) -> Result<Vec<RoleGrant>, GeectlError> {
    let mut grants = Vec::new();
    for value in values {
        let grant = match value.split_once(':') {
            Some((login, role)) if !login.is_empty() && !role.is_empty() => {
                if !valid_obs_login(login) {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("invalid OBS person name: {login:?}"),
                    ));
                }
                RoleGrant::person(login, role)
            }
            _ => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid person role {value:?}: expected LOGIN:ROLE"),
                ));
            }
        };
        if !grants.iter().any(|held: &RoleGrant| {
            held.person.as_deref() == grant.person.as_deref() && held.role == grant.role
        }) {
            grants.push(grant);
        }
    }
    Ok(grants)
}

/// Validate `--remove-person LOGIN` values: every login must be a
/// valid OBS login name, against the server's format — which already
/// refuses `:`, so no separate check is needed. The library
/// validates the login too, but only on the live path — dry-run
/// never reaches it — so the CLI validates up front and both modes
/// reject a bad login.
fn validate_person_logins(values: &[String]) -> Result<(), GeectlError> {
    for login in values {
        if !valid_obs_login(login) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS person name: {login:?}"),
            ));
        }
    }
    Ok(())
}

/// Dedupe `--remove-person` logins, keeping the first occurrence:
/// a repeated login would otherwise plan twice and fail on the
/// second removal, after the first already applied.
fn dedupe_logins(values: Vec<String>) -> Vec<String> {
    let mut kept = Vec::new();
    for value in values {
        if !kept.contains(&value) {
            kept.push(value);
        }
    }
    kept
}

/// Validate the `--add-person` roles up front: the library
/// validates them too, but only when the grant runs — after the
/// field write — so an invalid role would apply the fields first.
fn validate_person_roles(grants: &[RoleGrant], what: &str) -> Result<(), GeectlError> {
    for grant in grants {
        validate_role(&grant.role, what)?;
    }
    Ok(())
}

/// The roles `login` holds in `persons`, in meta order,
/// deduplicated.
fn roles_of_person<'a>(persons: &'a [NamedRole], login: &str) -> Vec<&'a str> {
    let mut roles = Vec::new();
    for entry in persons {
        if entry.name == login && !roles.contains(&entry.role.as_str()) {
            roles.push(entry.role.as_str());
        }
    }
    roles
}

/// Apply the `--add-person` grants to a meta's persons in memory,
/// so a dry-run result payload carries the persons the flags set.
/// A grant already present adds nothing, like the library call.
fn apply_person_adds(persons: &mut Vec<NamedRole>, grants: &[RoleGrant]) {
    for grant in grants {
        let name = grant.person.as_deref().unwrap_or_default();
        if !persons
            .iter()
            .any(|entry| entry.name == name && entry.role == grant.role)
        {
            persons.push(NamedRole {
                name: name.to_string(),
                role: grant.role.clone(),
                email: None,
                realname: None,
            });
        }
    }
}

/// The removal plan for `--remove-person` on a project: each
/// login with the roles it holds, from the meta as read. Computed
/// before any write, so a removal that cannot happen fails before
/// the fields apply: a login holding no role is an error, never a
/// silent no-op, and removing the last maintainer is refused. A
/// repeated login plans once. The last-maintainer refusal is
/// end-state aware: co-requested maintainer grants to someone who
/// is not being removed count — a handover in one call keeps a
/// maintainer — but a grant to a person being removed does not,
/// because the removal runs before that grant could apply. The
/// library refuses it per call too; without the pre-check a
/// multi-role removal would apply partially.
fn plan_project_removals(
    project: &str,
    current: &ProjectMeta,
    logins: &[String],
    adds: &[RoleGrant],
) -> Result<Vec<(String, Vec<String>)>, GeectlError> {
    let mut plan: Vec<(String, Vec<String>)> = Vec::new();
    for login in logins {
        if plan.iter().any(|(held, _)| held == login) {
            continue;
        }
        let roles = roles_of_person(&current.persons, login);
        if roles.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("person {login} holds no role on project {project}"),
            ));
        }
        plan.push((
            login.clone(),
            roles.into_iter().map(str::to_string).collect(),
        ));
    }
    let removes_a_maintainer = plan
        .iter()
        .any(|(_, roles)| roles.iter().any(|role| role.as_str() == "maintainer"));
    if removes_a_maintainer {
        let kept_maintainer = current.persons.iter().any(|entry| {
            entry.role == "maintainer" && !plan.iter().any(|(login, _)| login == &entry.name)
        }) || current
            .groups
            .iter()
            .any(|entry| entry.role == "maintainer")
            || adds.iter().any(|grant| {
                grant.role == "maintainer"
                    && grant
                        .person
                        .as_deref()
                        .is_some_and(|name| !plan.iter().any(|(login, _)| login.as_str() == name))
            });
        if !kept_maintainer {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to remove the last maintainer of project {project}: the project would have no maintainer left; grant a maintainer role to someone who is not being removed first"
                ),
            ));
        }
    }
    Ok(plan)
}

/// The removal plan for `--remove-person` on a package: same
/// terms as `plan_project_removals`, except removing the last
/// package maintainer is allowed — the project maintainers still
/// cover the package. A repeated login plans once.
fn plan_package_removals(
    project: &str,
    package: &str,
    current: &PackageMeta,
    logins: &[String],
) -> Result<Vec<(String, Vec<String>)>, GeectlError> {
    let mut plan = Vec::new();
    for login in logins {
        if plan.iter().any(|(held, _)| held == login) {
            continue;
        }
        let roles = roles_of_person(&current.persons, login);
        if roles.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("person {login} holds no role on package {project}/{package}"),
            ));
        }
        plan.push((
            login.clone(),
            roles.into_iter().map(str::to_string).collect(),
        ));
    }
    Ok(plan)
}

/// Apply the person flags of a `set-project-meta` call: removals
/// first, then additions, so the pair moves a person to a new role.
/// A maintainer grant to someone who is not being removed applies
/// before the removals, so a handover in one call keeps a
/// maintainer (the plan already counted it). Removals run from
/// the pre-validated plan, one library removal per role
/// (force-confirmed: the flag names the person to remove). In
/// dry-run a removal records a per-role plan entry from the same
/// pre-validated plan — the roles are read from the current meta,
/// like the live path — while an addition records its own per-role
/// entry through the library call.
fn apply_project_person_changes(
    client: &ObsClient<'_>,
    project: &str,
    removals: &[(String, Vec<String>)],
    flags: &ProjectMetaFlags,
    dry_run: &DryRun,
) -> Result<(), GeectlError> {
    // A maintainer grant to someone who is not being removed runs
    // before the removals: without it the removal of the last
    // maintainer would fail before the grant could restore one.
    let (pre_grants, post_grants): (Vec<&RoleGrant>, Vec<&RoleGrant>) =
        flags.add_person.iter().partition(|grant| {
            grant.role == "maintainer"
                && grant.person.as_deref().is_some_and(|name| {
                    !flags
                        .remove_person
                        .iter()
                        .any(|login| login.as_str() == name)
                })
        });
    for grant in pre_grants {
        let _ = client.role_add_project(project, grant, &[], dry_run)?;
    }
    if dry_run.enabled() {
        for (login, roles) in removals {
            for role in roles {
                dry_run.note(&format!(
                    "would: remove {role} role for person {login} from project {project}"
                ));
            }
        }
    } else {
        for (login, roles) in removals {
            for role in roles {
                let _ = client.role_remove_project(
                    project,
                    &RoleGrant::person(login, role),
                    true,
                    dry_run,
                )?;
            }
        }
    }
    for grant in post_grants {
        let _ = client.role_add_project(project, grant, removals, dry_run)?;
    }
    Ok(())
}

/// Apply the person flags of a `set-package-meta` call: same terms
/// as `apply_project_person_changes`.
fn apply_package_person_changes(
    client: &ObsClient<'_>,
    project: &str,
    package: &str,
    removals: &[(String, Vec<String>)],
    flags: &PackageMetaFlags,
    dry_run: &DryRun,
    bypass: DevelGuardBypass,
) -> Result<(), GeectlError> {
    // The opt-in devel-project guard: off by default,
    // `--force` bypasses it. Person changes write the package
    // meta through the role calls, so they need the same guard
    // as the field write in `set_package_meta` — without it a
    // person-only change into a devel project would proceed
    // unguarded. It runs before the dry-run plan, so the plan
    // refuses a write the live path would refuse; it runs only
    // when there is a person change to apply.
    if flags.has_person_changes() {
        refuse_devel_project_target(client, project, package, "set-package-meta", bypass)?;
    }
    if dry_run.enabled() {
        for (login, roles) in removals {
            for role in roles {
                dry_run.note(&format!(
                    "would: remove {role} role for person {login} from package {project}/{package}"
                ));
            }
        }
    } else {
        for (login, roles) in removals {
            for role in roles {
                let _ = client.role_remove_package(
                    project,
                    package,
                    &RoleGrant::person(login, role),
                    true,
                    dry_run,
                )?;
            }
        }
    }
    for grant in &flags.add_person {
        let _ = client.role_add_package(project, package, grant, removals, dry_run)?;
    }
    Ok(())
}

/// One direct maintainer change (`maintainer-add`,
/// `maintainer-delete`, `set-bugowner`): the devel-project guard
/// runs first for a package target, like the person flags of
/// `set-package-meta`, then the library role call plans or
/// writes from the live meta.
#[allow(clippy::too_many_arguments)]
fn maintainer_command(
    client: &ObsClient<'_>,
    debug: &Debug,
    live: bool,
    action: &str,
    project: &str,
    package: Option<&str>,
    person: Option<&str>,
    group: Option<&str>,
    role: &str,
    force: Option<bool>,
    bypass_devel_guard: bool,
) -> Result<CommandOutput, GeectlError> {
    let grant = RoleGrant::new(person, group, role);
    validate_maintainer_change(action, project, package, &grant)?;
    if let Some(package) = package {
        refuse_devel_project_target(
            client,
            project,
            package,
            match action {
                "add" => "maintainer-add",
                "delete" => "maintainer-delete",
                _ => "set-bugowner",
            },
            DevelGuardBypass::from_flag(bypass_devel_guard),
        )?;
    }
    let dry_run = DryRun::new(!live).with_debug(debug.clone());
    let changed = match (action, package) {
        ("add", Some(package)) => {
            client.role_add_package(project, package, &grant, &[], &dry_run)?
        }
        ("add", None) => client.role_add_project(project, &grant, &[], &dry_run)?,
        ("delete", Some(package)) => client.role_remove_package(
            project,
            package,
            &grant,
            force.unwrap_or(false),
            &dry_run,
        )?,
        ("delete", None) => {
            client.role_remove_project(project, &grant, force.unwrap_or(false), &dry_run)?
        }
        (_, Some(package)) => client.set_bugowner_package(
            project,
            package,
            &grant,
            force.unwrap_or(false),
            &dry_run,
        )?,
        (_, None) => {
            client.set_bugowner_project(project, &grant, force.unwrap_or(false), &dry_run)?
        }
    };
    let plan = if dry_run.enabled() {
        Some(dry_run.plan())
    } else {
        None
    };
    Ok(maintainer_result(
        action,
        project,
        package,
        person,
        group,
        role,
        force,
        bypass_devel_guard,
        changed,
        dry_run.enabled(),
        plan,
    ))
}

/// The maintainer-change result: the payload carries the target,
/// the grantee, the role, the confirmations, and whether the
/// meta changed (or would change in dry-run); the text carries
/// the confirmations too, and a no-op reads as one.
#[allow(clippy::too_many_arguments)]
fn maintainer_result(
    action: &str,
    project: &str,
    package: Option<&str>,
    person: Option<&str>,
    group: Option<&str>,
    role: &str,
    force: Option<bool>,
    bypass_devel_guard: bool,
    changed: bool,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "package": package,
        "person": person,
        "group": group,
        "role": role,
        "force": force,
        "bypass_devel_guard": bypass_devel_guard,
        "changed": changed,
    });
    let grantee = match (person, group) {
        (Some(person), _) => format!("person {person}"),
        (_, Some(group)) => format!("group {group}"),
        _ => "nobody".to_string(),
    };
    let target = match package {
        Some(package) => format!("package {project}/{package}"),
        None => format!("project {project}"),
    };
    let mut parts: Vec<&str> = Vec::new();
    if force == Some(true) {
        parts.push("force");
    }
    if bypass_devel_guard {
        parts.push("bypass-devel-guard");
    }
    let suffix = if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    };
    let result_line = match dry_run_skip_result_line(&plan) {
        Some(skip) => format!("{skip}{suffix}"),
        None => match (action, dry_run, changed) {
            ("add", true, _) => {
                format!("dry-run: would add {role} role for {grantee} on {target}{suffix}")
            }
            ("add", false, true) => {
                format!("added {role} role for {grantee} on {target}{suffix}")
            }
            ("add", false, false) => {
                format!("{role} role for {grantee} already present on {target}{suffix}")
            }
            ("delete", true, _) => {
                format!("dry-run: would remove {role} role for {grantee} from {target}{suffix}")
            }
            ("delete", false, _) => {
                format!("removed {role} role for {grantee} from {target}{suffix}")
            }
            (_, true, _) => {
                format!("dry-run: would set bugowner for {grantee} on {target}{suffix}")
            }
            (_, false, true) => format!("set bugowner for {grantee} on {target}{suffix}"),
            (_, false, false) => {
                format!("bugowner for {grantee} already set on {target}{suffix}")
            }
        },
    };
    let header = match package {
        Some(package) => format!("project: {project} package: {package}"),
        None => format!("project: {project}"),
    };
    mutation_result(payload, header, result_line, dry_run, plan)
}

fn maintainers_result(
    project: &str,
    package: &str,
    maintainers: Vec<NamedRole>,
) -> Result<CommandOutput, GeectlError> {
    let payload = json!({
        "project": project,
        "package": package,
        "maintainers": maintainers.iter().map(named_role_json).collect::<Vec<_>>(),
    });
    Ok(CommandOutput::new(
        payload,
        with_header(
            &format!("project: {project} package: {package}"),
            render_maintainers(&maintainers)?,
        ),
    ))
}

fn project_maintainers_result(
    project: &str,
    maintainers: Vec<NamedRole>,
) -> Result<CommandOutput, GeectlError> {
    let payload = json!({
        "project": project,
        "maintainers": maintainers.iter().map(named_role_json).collect::<Vec<_>>(),
    });
    Ok(CommandOutput::new(
        payload,
        with_header(
            &format!("project: {project}"),
            render_maintainers(&maintainers)?,
        ),
    ))
}

fn render_maintainers(maintainers: &[NamedRole]) -> Result<String, GeectlError> {
    if maintainers.is_empty() {
        return Ok("no maintainers".to_string());
    }
    // The name and email are stripped at the render, leaving a
    // marker where characters were removed.
    let rows: Vec<Vec<String>> = maintainers
        .iter()
        .map(|role| {
            vec![
                strip_terminal_controls_marked(&role.name),
                role.role.clone(),
                role.email
                    .as_deref()
                    .map(strip_terminal_controls_marked)
                    .unwrap_or_default(),
            ]
        })
        .collect();
    render_table(&["NAME", "ROLE", "EMAIL"], &rows)
}

/// The OBS scope of a maintainer row: whether the owner entry
/// carrying the name names the package itself or the project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObsMaintainerScope {
    Package,
    Project,
}

impl ObsMaintainerScope {
    fn as_str(self) -> &'static str {
        match self {
            ObsMaintainerScope::Package => "package",
            ObsMaintainerScope::Project => "project",
        }
    }
}

/// One maintainer in the union of the OBS index and the git
/// `_maintainership.json` index: the login (a git group carries
/// its `@` prefix), the indexes naming it, the OBS scope when the
/// OBS index names it, and the OBS email when the OBS index
/// carries one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UnionMaintainer {
    name: String,
    sources: Vec<&'static str>,
    obs_scope: Option<ObsMaintainerScope>,
    email: Option<String>,
}

/// The OBS maintainers of a package with their scope: the owners
/// filtered to role `maintainer` (persons and groups), as
/// `client.maintainers` reports them, but keeping whether each
/// owner entry names the package itself. A name the package
/// itself names is package scope; any other entry — the project
/// fallback — is project scope.
fn obs_maintainers_with_scope(
    owners: &[Owner],
    package: &str,
) -> Vec<(String, ObsMaintainerScope, Option<String>)> {
    let mut rows = Vec::new();
    for owner in owners {
        let scope = if owner.package.as_deref() == Some(package) {
            ObsMaintainerScope::Package
        } else {
            ObsMaintainerScope::Project
        };
        for role in owner.persons.iter().chain(owner.groups.iter()) {
            if role.role == "maintainer" {
                rows.push((role.name.clone(), scope, role.email.clone()));
            }
        }
    }
    rows
}

/// Merge the OBS maintainers and the git package maintainers
/// into one sorted, de-duplicated list: a name in both indexes
/// is one row naming both sources. The match is ASCII case-insensitive:
/// an OBS/Gitea login case divergence is one row, not two, and
/// the first-seen spelling wins. The OBS scope is `package`
/// when any OBS entry carrying the name names the package
/// itself, else `project`. The email is the OBS one — the git
/// index carries none — and the first non-None OBS email in row
/// order wins when a name carries two (package and project scope).
fn union_maintainers(
    obs: Vec<(String, ObsMaintainerScope, Option<String>)>,
    git: Vec<String>,
) -> Vec<UnionMaintainer> {
    let mut rows: Vec<UnionMaintainer> = Vec::new();
    for (name, scope, email) in obs {
        match rows
            .iter_mut()
            .find(|row| row.name.eq_ignore_ascii_case(&name))
        {
            Some(row) => {
                if row.obs_scope == Some(ObsMaintainerScope::Project)
                    && scope == ObsMaintainerScope::Package
                {
                    row.obs_scope = Some(ObsMaintainerScope::Package);
                }
                if row.email.is_none() {
                    row.email = email;
                }
            }
            None => rows.push(UnionMaintainer {
                name,
                sources: vec!["obs"],
                obs_scope: Some(scope),
                email,
            }),
        }
    }
    for name in git {
        match rows
            .iter_mut()
            .find(|row| row.name.eq_ignore_ascii_case(&name))
        {
            Some(row) => {
                if !row.sources.contains(&"git") {
                    row.sources.push("git");
                }
            }
            None => rows.push(UnionMaintainer {
                name,
                sources: vec!["git"],
                obs_scope: None,
                email: None,
            }),
        }
    }
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    rows
}

fn maintainers_union_result(
    project: &str,
    package: &str,
    git_repo: Option<&str>,
    git_status: &str,
    maintainers: Vec<UnionMaintainer>,
) -> Result<CommandOutput, GeectlError> {
    let payload = json!({
        "project": project,
        "package": package,
        "git_repo": git_repo,
        "git_status": git_status,
        "maintainers": maintainers.iter().map(union_maintainer_json).collect::<Vec<_>>(),
    });
    Ok(CommandOutput::new(
        payload,
        with_header(
            &format!("project: {project} package: {package}"),
            render_union_maintainers(git_repo, git_status, package, &maintainers)?,
        ),
    ))
}

fn union_maintainer_json(maintainer: &UnionMaintainer) -> Value {
    json!({
        "name": maintainer.name,
        "sources": maintainer.sources,
        "obs_scope": maintainer.obs_scope.map(ObsMaintainerScope::as_str),
        "email": maintainer.email,
    })
}

/// The union as text: the git line first — which repo was
/// consulted and what it held — then the table, or `no
/// maintainers` when neither index names anyone.
fn render_union_maintainers(
    git_repo: Option<&str>,
    git_status: &str,
    package: &str,
    maintainers: &[UnionMaintainer],
) -> Result<String, GeectlError> {
    let git_line = match (git_repo, git_status) {
        (Some(repo), "ok") => format!("git: {repo}"),
        (Some(repo), "no-file") => format!("git: {repo} (no _maintainership.json)"),
        (Some(repo), "no-entry") => format!("git: {repo} (no entry for {package})"),
        (None, _) => "git: none".to_string(),
        (Some(repo), _) => format!("git: {repo}"),
    };
    if maintainers.is_empty() {
        return Ok(format!(
            "{git_line}
no maintainers"
        ));
    }
    let rows: Vec<Vec<String>> = maintainers
        .iter()
        .map(|maintainer| {
            vec![
                strip_terminal_controls_marked(&maintainer.name),
                maintainer.sources.join(", "),
                maintainer
                    .obs_scope
                    .map(ObsMaintainerScope::as_str)
                    .unwrap_or("-")
                    .to_string(),
                maintainer
                    .email
                    .as_deref()
                    .map(strip_terminal_controls_marked)
                    .unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    Ok(format!(
        "{git_line}
{}",
        render_table(&["NAME", "SOURCES", "OBS_SCOPE", "EMAIL"], &rows)?
    ))
}

fn link_target_result(
    project: &str,
    package: &str,
    target: &Option<(String, String)>,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "package": package,
        "target": target.as_ref().map(|(project, package)| json!({
            "project": project,
            "package": package,
        })),
    });
    let text = match target {
        Some((project, package)) => format!("link: {project}/{package}"),
        None => "no link".to_string(),
    };
    CommandOutput::new(
        payload,
        with_header(&format!("project: {project} package: {package}"), text),
    )
}

/// The `expand-link` result: the payload carries the package, the
/// link target and baserev when it is a link, and the merged files
/// (name + md5); the text carries the package header, the link
/// line, and the files as the `list-files` table.
fn expand_link_result(
    project: &str,
    package: &str,
    rev: Option<&RevisionSpec>,
    expanded: &ExpandedLink,
) -> Result<CommandOutput, GeectlError> {
    let payload = json!({
        "project": project,
        "package": package,
        "rev": match rev {
            None => Value::Null,
            Some(RevisionSpec::Rev(n)) => json!(n),
            Some(RevisionSpec::Md5(md5)) => json!(md5),
            Some(RevisionSpec::Sha(sha)) => json!(sha),
        },
        "target": expanded.target.as_ref().map(|(project, package)| json!({
            "project": project,
            "package": package,
        })),
        "baserev": expanded.baserev,
        "branch": expanded.branch,
        "files": expanded
            .files
            .iter()
            .map(source_file_json)
            .collect::<Vec<_>>(),
    });
    let link_line = match &expanded.target {
        Some((target_project, target_package)) => {
            let mut line = format!("link: {target_project}/{target_package}");
            if let Some(baserev) = &expanded.baserev {
                line.push_str(&format!(" baserev: {baserev}"));
            }
            if expanded.branch {
                line.push_str(" (branch)");
            }
            line
        }
        None => "no link".to_string(),
    };
    Ok(CommandOutput::new(
        payload,
        with_header(
            &format!("project: {project} package: {package}"),
            format!("{link_line}\n{}", render_source_files(&expanded.files)?),
        ),
    ))
}

/// The `sle-membership` result: the payload carries the target,
/// the package, the verdict spelling, the redirect coordinates
/// when a decline applies, and the routing config the verdict was
/// decided from; the text carries the same as lines.
fn sle_membership_result(
    project: &str,
    package: &str,
    membership: &SleMembership,
) -> CommandOutput {
    let (sle_project, pseudometa_project, pseudometa_package, packagelist_file) =
        match &membership.kind {
            SleMembershipKind::NotSle => (None, None, None, None),
            SleMembershipKind::SleBase { sle_project } => {
                (Some(sle_project.as_str()), None, None, None)
            }
            SleMembershipKind::Slfo {
                pseudometa_project,
                pseudometa_package,
                packagelist_file,
            } => (
                None,
                Some(pseudometa_project.as_str()),
                Some(pseudometa_package.as_str()),
                Some(packagelist_file.as_str()),
            ),
        };
    let config = &membership.config;
    let payload = json!({
        "project": project,
        "package": package,
        "membership": membership.kind.as_str(),
        "sle_project": sle_project,
        "pseudometa_project": pseudometa_project,
        "pseudometa_package": pseudometa_package,
        "slfo_packagelist_file": packagelist_file,
        "config": {
            "allow_source_in_sle": config.allow_source_in_sle,
            "sle_project": config.sle_project,
            "slfo_packagelist_file": config.slfo_packagelist_file,
            "pseudometa_project": config.pseudometa_project,
            "pseudometa_package": config.pseudometa_package,
        },
    });
    let text = match &membership.kind {
        SleMembershipKind::NotSle => {
            format!("membership: not-sle (may submit to {project} directly)")
        }
        SleMembershipKind::SleBase { sle_project } => format!(
            "membership: sle-base (submit to {sle_project} through the SLE workflow)"
        ),
        SleMembershipKind::Slfo { .. } => {
            "membership: slfo (update through a Leap feature request: https://code.opensuse.org/leap/features/issues)"
                .to_string()
        }
    };
    CommandOutput::new(
        payload,
        with_header(&format!("project: {project} package: {package}"), text),
    )
}

fn devel_project_result(target: &str, package: &str, devel: Option<DevelRecord>) -> CommandOutput {
    let payload = json!({
        "project": target,
        "package": package,
        "devel_project": devel.as_ref().map(|record| record.project.as_str()),
        "devel_package": devel.as_ref().map(|record| record.package.as_str()),
        "source": devel.as_ref().map(|record| record.source.as_str()),
    });
    let text = match &devel {
        Some(record) => {
            format!(
                "devel project: {} package: {} (source: {})",
                record.project,
                record.package,
                record.source.as_str()
            )
        }
        None => "no devel project".to_string(),
    };
    CommandOutput::new(
        payload,
        with_header(&format!("project: {target} package: {package}"), text),
    )
}

/// The `versions` result: the payload carries the package and one
/// product/version pair per still-supported product (null when the
/// product does not carry the package); the text carries the package
/// header and the same pairs as a table, with `-` for no version.
fn versions_result(
    package: &str,
    versions: Vec<ProductVersion>,
) -> Result<CommandOutput, GeectlError> {
    // The version is server-parsed spec text: the payload keeps it
    // raw, like the other builders, and only the table strips it at
    // the render, leaving a marker where characters were removed.
    let payload = json!({
        "package": package,
        "versions": versions
            .iter()
            .map(|entry| json!({
                "product": entry.product,
                "version": entry.version,
            }))
            .collect::<Vec<_>>(),
    });
    let rows: Vec<Vec<String>> = versions
        .iter()
        .map(|entry| {
            vec![
                entry.product.clone(),
                entry
                    .version
                    .as_deref()
                    .map(strip_terminal_controls_marked)
                    .unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    Ok(CommandOutput::new(
        payload,
        with_header(
            &format!("package: {package}"),
            render_table(&["product", "version"], &rows)?,
        ),
    ))
}

/// The `published-version` result: the payload carries the query
/// coordinates and one row per published version (the project and
/// repository carrying it, its architecture, epoch, version,
/// release, file name and answering index); the text carries the
/// coordinate header and the same rows as a table, or the
/// no-version line when the repository carries no such binary.
fn published_version_result(
    project: &str,
    repository: &str,
    package: &str,
    arch: &str,
    versions: Vec<PublishedVersion>,
) -> Result<CommandOutput, GeectlError> {
    // The version fields are server text: the payload keeps them
    // raw, like the other builders, and only the table strips them
    // at the render, leaving a marker where characters were
    // removed.
    let payload = json!({
        "project": project,
        "repository": repository,
        "package": package,
        "arch": arch,
        "versions": versions
            .iter()
            .map(|entry| json!({
                "project": entry.project,
                "repository": entry.repository,
                "arch": entry.arch,
                "epoch": entry.epoch,
                "version": entry.version,
                "release": entry.release,
                "filename": entry.filename,
                "source": entry.source.as_str(),
            }))
            .collect::<Vec<_>>(),
    });
    let header = format!("project: {project} repository: {repository} package: {package}");
    if versions.is_empty() {
        return Ok(CommandOutput::new(
            payload,
            with_header(&header, "no published version".to_string()),
        ));
    }
    let rows: Vec<Vec<String>> = versions
        .iter()
        .map(|entry| {
            let version = match &entry.epoch {
                Some(epoch) => format!("{epoch}:{}", entry.version),
                None => entry.version.clone(),
            };
            vec![
                strip_terminal_controls_marked(&entry.project),
                strip_terminal_controls_marked(&entry.repository),
                strip_terminal_controls_marked(&entry.arch),
                strip_terminal_controls_marked(&version),
                strip_terminal_controls_marked(&entry.release),
                entry.source.as_str().to_string(),
            ]
        })
        .collect();
    Ok(CommandOutput::new(
        payload,
        with_header(
            &header,
            render_table(
                &[
                    "project",
                    "repository",
                    "arch",
                    "version",
                    "release",
                    "source",
                ],
                &rows,
            )?,
        ),
    ))
}

/// Keep only exact-name matches when `exact` is set; otherwise the
/// matches as returned (substring matches on name, title, and
/// description). The library has no exact search, so the filter runs
/// here — this is what makes osc's default reachable from the CLI.
fn apply_exact<T>(
    matches: Vec<T>,
    term: &str,
    exact: bool,
    name_of: impl Fn(&T) -> &str,
) -> Vec<T> {
    if !exact {
        return matches;
    }
    matches
        .into_iter()
        .filter(|match_| name_of(match_) == term)
        .collect()
}

// ---------------------------------------------------------------------
// JSON payload builders: typed values only, no XML anywhere.
// ---------------------------------------------------------------------

fn named_role_json(role: &NamedRole) -> Value {
    json!({
        "name": role.name,
        "role": role.role,
        "email": role.email,
    })
}

fn repository_json(repository: &Repository) -> Value {
    // The full shape: a get must round-trip into a whole-file set
    // without dropping rebuild/block/linkedbuild, downloads,
    // release targets, or host systems — a lossy get would silently
    // drop them on the write.
    json!({
        "name": repository.name,
        "arch": repository.arch,
        "paths": repository
            .paths
            .iter()
            .map(|(project, repository)| json!({
                "project": project,
                "repository": repository,
            }))
            .collect::<Vec<_>>(),
        "rebuild": repository.rebuild,
        "block": repository.block,
        "linkedbuild": repository.linkedbuild,
        "downloads": repository
            .downloads
            .iter()
            .map(|download| json!({
                "arch": download.arch,
                "url": download.url,
                "repotype": download.repotype,
                "archfilter": download.archfilter,
                "pubkey": download.pubkey,
                "master": download.master.as_ref().map(|master| json!({
                    "url": master.url,
                    "sslfingerprint": master.sslfingerprint,
                })),
            }))
            .collect::<Vec<_>>(),
        "release_targets": repository
            .release_targets
            .iter()
            .map(|target| json!({
                "project": target.project,
                "repository": target.repository,
                "trigger": target.trigger,
            }))
            .collect::<Vec<_>>(),
        "hostsystem": repository
            .hostsystem
            .iter()
            .map(|(project, repository)| json!({
                "project": project,
                "repository": repository,
            }))
            .collect::<Vec<_>>(),
    })
}

fn source_file_json(file: &SourceFile) -> Value {
    json!({
        "name": file.name,
        "size": file.size,
        "mtime": file.mtime,
        "md5": file.md5,
    })
}

fn history_entry_json(entry: &HistoryEntry) -> Value {
    json!({
        "rev": entry.rev,
        "vrev": entry.vrev,
        "srcmd5": entry.srcmd5,
        "version": entry.version,
        "time": entry.time,
        "user": entry.user,
        "comment": entry.comment,
        "request_id": entry.request_id,
    })
}

fn file_patch_json(patch: &FilePatch) -> Value {
    json!({
        "filename": patch.filename,
        "status": file_patch_status(patch.status),
        "diff": patch.diff,
        "binary": patch.binary,
        "md5": patch.md5,
        "size": patch.size,
    })
}

fn package_diff_json(diff: &PackageDiff) -> Value {
    json!({
        "name": diff.name,
        "status": package_diff_status(diff.status),
        "files": diff.files.iter().map(file_patch_json).collect::<Vec<_>>(),
        "requests": diff.requests,
    })
}

/// A role in an owner payload: the shared role fields plus the
/// realname `whois()` filled in, so the payload carries what the
/// verbose text renders (`realname` is null for groups and for
/// persons whose `whois()` carries none).
fn owner_named_role_json(role: &NamedRole) -> Value {
    json!({
        "name": role.name,
        "role": role.role,
        "email": role.email,
        "realname": role.realname,
    })
}

fn owner_json(owner: &Owner) -> Value {
    json!({
        "root_project": owner.root_project,
        "project": owner.project,
        "package": owner.package,
        "persons": owner
            .persons
            .iter()
            .map(owner_named_role_json)
            .collect::<Vec<_>>(),
        "groups": owner
            .groups
            .iter()
            .map(owner_named_role_json)
            .collect::<Vec<_>>(),
    })
}

fn package_match_json(match_: &PackageMatch) -> Value {
    json!({
        "name": match_.name,
        "project": match_.project,
        "title": match_.title,
        "description": match_.description,
    })
}

fn project_match_json(match_: &ProjectMatch) -> Value {
    json!({
        "name": match_.name,
        "title": match_.title,
        "description": match_.description,
    })
}

fn staged_request_json(request: &StagedRequest) -> Value {
    json!({
        "id": request.id,
        "type": request.request_type,
        "creator": request.creator,
        "state": request.state,
        "package": request.package,
        "superseded_by": request.superseded_by,
    })
}

fn staging_project_json(project: &StagingProject) -> Value {
    json!({
        "name": project.name,
        "state": project.state,
        "staged_requests": project
            .staged_requests
            .as_ref()
            .map(|requests| requests.iter().map(staged_request_json).collect::<Vec<_>>()),
        "untracked_requests": project
            .untracked_requests
            .as_ref()
            .map(|requests| requests.iter().map(staged_request_json).collect::<Vec<_>>()),
        "obsolete_requests": project
            .obsolete_requests
            .as_ref()
            .map(|requests| requests.iter().map(staged_request_json).collect::<Vec<_>>()),
        "missing_reviews": project.missing_reviews.as_ref().map(|reviews| {
            reviews.iter().map(missing_review_json).collect::<Vec<_>>()
        }),
        "building_repositories": project.building_repositories.as_ref().map(|repos| {
            repos.iter().map(building_repository_json).collect::<Vec<_>>()
        }),
        "broken_packages": project.broken_packages.as_ref().map(|packages| {
            packages.iter().map(broken_package_json).collect::<Vec<_>>()
        }),
        "missing_checks": project.missing_checks.as_ref().map(|checks| {
            checks.iter().map(staging_check_json).collect::<Vec<_>>()
        }),
        "checks": project.checks.as_ref().map(|checks| {
            checks.iter().map(staging_check_json).collect::<Vec<_>>()
        }),
    })
}

fn missing_review_json(review: &MissingReview) -> Value {
    json!({
        "package": review.package,
        "request": review.request,
        "state": review.state,
        "creator": review.creator,
        "by_group": review.by_group,
        "by_user": review.by_user,
        "by_package": review.by_package,
        "by_project": review.by_project,
    })
}

fn building_repository_json(repo: &BuildingRepository) -> Value {
    json!({
        "repository": repo.repository,
        "arch": repo.arch,
        "state": repo.state,
        "code": repo.code,
        "final": repo.final_count,
        "tobuild": repo.tobuild_count,
    })
}

fn broken_package_json(package: &BrokenPackage) -> Value {
    json!({
        "project": package.project,
        "package": package.package,
        "repository": package.repository,
        "arch": package.arch,
        "state": package.state,
    })
}

fn staging_check_json(check: &StagingCheck) -> Value {
    json!({
        "name": check.name,
        "state": check.state,
        "url": check.url,
        "required": check.required,
        "short_description": check.short_description,
    })
}

/// Now in UTC in the staging lock signature's timestamp shape
/// (`YYYY-MM-DDTHH:MM:SS.ffffff`). The civil conversion is the
/// `time` crate's calendar, like the other UTC renderings; a
/// system clock before the epoch refuses instead of recording
/// a lock every holder would judge long-expired.
fn staging_lock_now() -> Result<String, GeectlError> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| {
            GeectlError::new(
                ErrorKind::InternalError,
                "system clock predates the Unix epoch; cannot take a staging lock",
            )
        })?;
    staging_lock_timestamp(now.as_secs(), now.subsec_micros()).ok_or_else(|| {
        GeectlError::new(
            ErrorKind::InternalError,
            "system clock is outside the staging lock timestamp range",
        )
    })
}

fn staging_lock_timestamp(epoch_secs: u64, micros: u32) -> Option<String> {
    let nanos = epoch_secs as i128 * 1_000_000_000 + i128::from(micros) * 1_000;
    let dt = time::OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()?;
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{micros:06}",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    ))
}

/// One staging mutation result in both formats: the payload
/// fields the caller states, the header naming the target, and
/// the would-do or done line under the dry-run rule.
fn staging_mutation_result(
    payload: Value,
    header: String,
    would: String,
    done: String,
    dry_run: &DryRun,
) -> CommandOutput {
    let plan = if dry_run.enabled() {
        Some(dry_run.plan())
    } else {
        None
    };
    let result_line = if dry_run.enabled() {
        format!("dry-run: would {would}")
    } else {
        done
    };
    mutation_result(payload, header, result_line, dry_run.enabled(), plan)
}

fn render_excluded_requests(excluded: &[ExcludedRequest]) -> Result<String, GeectlError> {
    if excluded.is_empty() {
        return Ok("no excluded requests".to_string());
    }
    let rows: Vec<Vec<String>> = excluded
        .iter()
        .map(|request| {
            vec![
                request.id.to_string(),
                request.package.clone().unwrap_or_else(|| "-".to_string()),
                request
                    .description
                    .clone()
                    .unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    render_table(&["ID", "PACKAGE", "DESCRIPTION"], &rows)
}

/// A stored meta URL for show output: the stored value
/// sanitized. A pre-existing credentialed URL must never echo in
/// show output, like the set-result payloads — the shown value
/// still names the repo, and a credentialed value cannot be
/// re-entered through `meta set` (validation refuses it), so no
/// CLI round-trip is lost. `None` stays `None`.
fn meta_url_for_show(url: &Option<String>) -> Option<String> {
    url.as_deref().map(crate::url::sanitize_url_for_error)
}

fn project_meta_json(meta: &ProjectMeta) -> Value {
    json!({
        "name": meta.name,
        "kind": meta.kind,
        "title": meta.title,
        "description": meta.description,
        "url": meta_url_for_show(&meta.url),
        "scmsync": meta_url_for_show(&meta.scmsync),
        "devel": meta.devel,
        "persons": meta.persons.iter().map(named_role_json).collect::<Vec<_>>(),
        "groups": meta.groups.iter().map(named_role_json).collect::<Vec<_>>(),
        "repositories": meta
            .repositories
            .iter()
            .map(repository_json)
            .collect::<Vec<_>>(),
        "maintenance": meta.maintenance,
    })
}

fn package_meta_json(meta: &PackageMeta) -> Value {
    json!({
        "name": meta.name,
        "project": meta.project,
        "title": meta.title,
        "description": meta.description,
        "url": meta_url_for_show(&meta.url),
        "scmsync": meta_url_for_show(&meta.scmsync),
        "releasename": meta.releasename,
        "devel": meta.devel.as_ref().map(|(project, package)| json!({
            "project": project,
            "package": package,
        })),
        "persons": meta.persons.iter().map(named_role_json).collect::<Vec<_>>(),
        "groups": meta.groups.iter().map(named_role_json).collect::<Vec<_>>(),
        "build": meta
            .build
            .iter()
            .map(|flag| {
                json!({
                    "enabled": flag.enabled,
                    "repository": flag.repository,
                    "arch": flag.arch,
                })
            })
            .collect::<Vec<_>>(),
    })
}

/// The login a `whois` read looks up: the given login, or the
/// authenticated user's login when none is given. Fails closed
/// when the configured credentials carry no username: a Bearer
/// token authenticates but names no user, so the missing input
/// is the login and the refusal stays `ConfigError` per the
/// `MissingCredentials` boundary in error.rs; with no usable
/// credential at all the refusal is `MissingCredentials`. An
/// SSH key set for the selected credential scope takes
/// precedence over an API key and a Basic pair, and a password
/// beside an SSH key is refused.
fn resolve_whois_login(
    login: &Option<String>,
    credentials: &Credentials,
) -> Result<String, GeectlError> {
    match login {
        Some(login) => Ok(login.clone()),
        None => match credentials.username() {
            Some(username) => Ok(username.to_string()),
            None => match credentials {
                // A Bearer token authenticates but names no user:
                // the missing input is the login, not the credential,
                // so this stays a ConfigError per the MissingCredentials
                // boundary in error.rs. The override is the whois login.
                Credentials::Bearer { .. } => Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "remote whois with no login and a Bearer token names no user - pass the login (`geectl remote whois [LOGIN]`), or {OBS_BEARER_USERNAME_GUIDANCE}"
                    ),
                )),
                // No usable HTTP credential at all: an SSH key alone
                // cannot authenticate HTTP either.
                _ => Err(GeectlError::new(
                    ErrorKind::MissingCredentials,
                    format!(
                        "remote whois with no login needs OBS credentials {OBS_CREDENTIALS_HINT}; a token alone names no user — configure a username + SSH key (SSH Signature, preferred; for api.opensuse.org register the public key in SUSE ID at id.suse.com), or a username/password pair as a Basic fallback only, or configure a Bearer token and pass the login (`geectl remote whois [LOGIN]`); for the selected credential scope, an SSH key takes precedence over an API key and a Basic pair, and a password beside an SSH key is refused"
                    ),
                )),
            },
        },
    }
}

fn person_json(person: &Person) -> Value {
    json!({
        "login": person.login,
        "email": person.email,
        "realname": person.realname,
        "state": person.state,
    })
}

/// The `group-members` result as JSON: the group and the member
/// logins, in server order. The text opens with the coordinate
/// header, then one login per line; a group with no members reads
/// `no members`. Logins are server strings: strip terminal
/// controls (visibly marked) and flatten every line separator, so a login
/// cannot inject a line or an escape sequence.
fn group_members_result(group: &str, members: &[String]) -> CommandOutput {
    let payload = json!({
        "group": group,
        "members": members,
    });
    let text = if members.is_empty() {
        format!("group: {group}\nno members")
    } else {
        format!(
            "group: {group}\n{}",
            members
                .iter()
                .map(|member| flatten_one_line(member))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    CommandOutput::new(payload, text)
}

/// The `notifications` result: the filters echoed, the count,
/// and one line per notification (id, event type, request when
/// named, title). Titles are server free text: flattened to one
/// line so a title cannot inject a line or an escape sequence
/// (terminal controls were stripped at parse).
fn notifications_result(
    kind: Option<&str>,
    read: bool,
    project: Option<&str>,
    group: Option<&str>,
    notifications: &[Notification],
) -> CommandOutput {
    let payload = json!({
        "kind": kind,
        "state": if read { "read" } else { "unread" },
        "project": project,
        "group": group,
        "count": notifications.len(),
        "notifications": notifications.iter().map(|notification| json!({
            "id": notification.id,
            "title": notification.title,
            "event_type": notification.event_type,
            "comment": notification.comment,
            "description": notification.description,
            "state": notification.state,
            "when": notification.when,
            "who": notification.who,
            "request_number": notification.request_number,
        })).collect::<Vec<_>>(),
    });
    let mut header = format!(
        "notifications state={} count={}",
        if read { "read" } else { "unread" },
        notifications.len()
    );
    if let Some(kind) = kind {
        header.push_str(&format!(" kind={kind}"));
    }
    if let Some(project) = project {
        header.push_str(&format!(" project={project}"));
    }
    if let Some(group) = group {
        header.push_str(&format!(" group={group}"));
    }
    let text = if notifications.is_empty() {
        format!("{header}\nno notifications")
    } else {
        let lines: Vec<String> = notifications
            .iter()
            .map(|notification| {
                let request = notification
                    .request_number
                    .map(|number| format!(" request {number}"))
                    .unwrap_or_default();
                format!(
                    "{} {}{} {}",
                    notification.id,
                    flatten_one_line(&notification.event_type),
                    request,
                    flatten_one_line(&notification.title)
                )
            })
            .collect();
        format!("{header}\n{}", lines.join("\n"))
    };
    CommandOutput::new(payload, text)
}

fn file_patch_status(status: FilePatchStatus) -> &'static str {
    match status {
        FilePatchStatus::Added => "added",
        FilePatchStatus::Modified => "modified",
        FilePatchStatus::Deleted => "deleted",
    }
}

fn package_diff_status(status: PackageDiffStatus) -> &'static str {
    match status {
        PackageDiffStatus::Identical => "identical",
        PackageDiffStatus::Differs => "differs",
        PackageDiffStatus::OnlyInOld => "only-in-old",
        PackageDiffStatus::OnlyInNew => "only-in-new",
    }
}

// ---------------------------------------------------------------------
// Text renderers. Tables have a header row and space-aligned columns,
// no borders, no truncation. Long free text (descriptions, comments)
// and verification values (md5, srcmd5) live in the JSON payload only.
// ---------------------------------------------------------------------

/// The `list-files` JSON payload: the coordinates, the revision
/// asked for, the listing's digests and link/service state, and
/// the files.
/// `expand` and `include_deleted` record which listing was read;
/// `srcmd5` is the final expanded revision on an expanded listing
/// and the unexpanded revision on a plain one, `link_lsrcmd5`
/// binds an expanded listing to the unexpanded revision it was
/// computed from, `link_xsrcmd5` names the link-stage identity
/// the link expansion produced (on a plain listing, the
/// expansion as of that read; not the final identity when a
/// service also expands), and `link_error` carries a broken
/// link's expansion error on the plain listing. The service
/// legs mirror the link legs in the stage model:
/// `service_code` is the service run's state,
/// `service_lsrcmd5` is the local service identity (the unexpanded-stage binding on the coded shape),
/// `service_xsrcmd5` names the final expanded identity the
/// service produced, and `service_error` carries a failed
/// run's error text; all four are null when the listing
/// carries no `<serviceinfo>`, and `service_code` is also
/// null on the codeless identity-only shape, where only
/// `service_lsrcmd5` stands.
fn list_files_payload(
    project: &str,
    package: &str,
    rev: Option<&RevisionSpec>,
    include_deleted: bool,
    expand: bool,
    listing: &DirectoryListing,
) -> Value {
    json!({
        "project": project,
        "package": package,
        "rev": match rev {
            None => Value::Null,
            Some(RevisionSpec::Rev(n)) => json!(n),
            Some(RevisionSpec::Md5(md5)) => json!(md5),
            Some(RevisionSpec::Sha(sha)) => json!(sha),
        },
        "srcmd5": listing.srcmd5,
        "link_lsrcmd5": listing.link_lsrcmd5,
        "link_xsrcmd5": listing.link_xsrcmd5,
        "link_error": listing.link_error,
        "service_code": listing
            .serviceinfo
            .as_ref()
            .and_then(|service| service.code)
            .map(|code| code.to_string()),
        "service_lsrcmd5": listing.serviceinfo.as_ref().and_then(|service| service.lsrcmd5.clone()),
        "service_xsrcmd5": listing.serviceinfo.as_ref().and_then(|service| service.xsrcmd5.clone()),
        "service_error": listing.serviceinfo.as_ref().and_then(|service| service.error.clone()),
        "include_deleted": include_deleted,
        "expand": expand,
        "files": listing
            .entries
            .iter()
            .map(source_file_json)
            .collect::<Vec<_>>(),
    })
}

/// The `list-files` text: the coordinate header, the link
/// expansion error when the listing carries one (the plain
/// listing of a broken link — the expanded read fails instead),
/// then the file table. The error is server text, flattened to
/// the one line it prints on.
fn render_list_files_text(
    project: &str,
    package: &str,
    listing: &DirectoryListing,
) -> Result<String, GeectlError> {
    let header = match &listing.link_error {
        Some(error) => format!(
            "project: {project} package: {package}\nlink_error: {}",
            flatten_one_line(error)
        ),
        None => format!("project: {project} package: {package}"),
    };
    Ok(with_header(&header, render_source_files(&listing.entries)?))
}

fn render_source_files(files: &[SourceFile]) -> Result<String, GeectlError> {
    if files.is_empty() {
        return Ok("no files".to_string());
    }
    // md5 stays JSON-only: it is a verification value, not a
    // human-readable identifier.
    let rows: Vec<Vec<String>> = files
        .iter()
        .map(|file| {
            vec![
                file.name.clone(),
                file.size
                    .map(|size| size.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                file.mtime
                    .map(|mtime| mtime.to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    render_table(&["NAME", "SIZE", "MTIME"], &rows)
}

fn render_history(entries: &[HistoryEntry]) -> Result<String, GeectlError> {
    if entries.is_empty() {
        return Ok("no revisions".to_string());
    }
    // The comment is long free text and the srcmd5 a verification
    // value: both stay JSON-only.
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|entry| {
            vec![
                entry.rev.to_string(),
                entry.vrev.to_string(),
                entry.version.clone().unwrap_or_else(|| "-".to_string()),
                entry
                    .time
                    .map(|time| time.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                entry.user.clone().unwrap_or_else(|| "-".to_string()),
                entry.request_id.clone().unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    render_table(
        &["REV", "VREV", "VERSION", "TIME", "USER", "REQUEST"],
        &rows,
    )
}

fn render_revision_patch(patch: &RevisionPatch) -> String {
    if patch.files.is_empty() {
        if patch.rev == 1 {
            // Revision 1 created the package: there is no previous
            // revision to diff against, not "no changes".
            return "revision 1 has no previous revision to diff against".to_string();
        }
        return format!("no changes in revision {}", patch.rev);
    }
    render_file_patch_sections(&patch.files)
}

/// The per-file diff sections of a two-package diff, verbatim: one
/// `file: <name> (<status>)` header per file, then the unified diff
/// itself (a binary file carries a note with its md5 and size
/// instead). A content rendering — the diffs are the server text, not
/// re-rendered.
fn render_diff_packages(files: &[FilePatch]) -> String {
    if files.is_empty() {
        return "no changes".to_string();
    }
    render_file_patch_sections(files)
}

/// One `file: <name> (<status>)` section per file patch, the diff
/// text verbatim underneath — or, for a binary file, a note with
/// the md5 and size the listing carried.
fn render_file_patch_sections(files: &[FilePatch]) -> String {
    let mut sections = Vec::new();
    for file in files {
        if file.binary {
            sections.push(format!(
                "file: {} ({})\n{}",
                flatten_one_line(&file.filename),
                file_patch_status(file.status),
                binary_file_note(file)
            ));
        } else {
            sections.push(format!(
                "file: {} ({})\n{}",
                flatten_one_line(&file.filename),
                file_patch_status(file.status),
                file.diff
            ));
        }
    }
    sections.join("\n")
}

/// The note under a binary file's section: the file is binary, with
/// the md5 and size the listing carried when it has them.
fn binary_file_note(file: &FilePatch) -> String {
    let mut note = "binary file".to_string();
    if let Some(md5) = &file.md5 {
        note.push_str(&format!(", md5: {md5}"));
    }
    if let Some(size) = file.size {
        note.push_str(&format!(", size: {size} bytes"));
    }
    note
}

fn render_named_roles(label: &str, roles: &[NamedRole]) -> Vec<String> {
    // The name is stripped at the render, leaving a marker where
    // characters were removed — meta roles round-trip to the server,
    // so the parse keeps the name verbatim.
    roles
        .iter()
        .map(|role| {
            format!(
                "{label} {} ({})",
                strip_terminal_controls_marked(&role.name),
                role.role
            )
        })
        .collect()
}

fn render_project_meta(meta: &ProjectMeta) -> String {
    let mut lines = vec![format!("name: {}", meta.name)];
    if let Some(title) = &meta.title {
        lines.push(format!("title: {}", strip_terminal_controls_marked(title)));
    }
    if let Some(description) = &meta.description {
        lines.push(format!(
            "description: {}",
            strip_terminal_controls_marked(description)
        ));
    }
    if let Some(url) = meta_url_for_show(&meta.url) {
        lines.push(format!("url: {url}"));
    }
    if let Some(scmsync) = meta_url_for_show(&meta.scmsync) {
        lines.push(format!("scmsync: {scmsync}"));
    }
    if let Some(devel) = &meta.devel {
        lines.push(format!("devel: {devel}"));
    }
    if let Some(kind) = &meta.kind {
        lines.push(format!("kind: {kind}"));
    }
    lines.extend(render_named_roles("person", &meta.persons));
    lines.extend(render_named_roles("group", &meta.groups));
    if !meta.maintenance.is_empty() {
        lines.push(format!("maintenance: {}", meta.maintenance.join(", ")));
    }
    for repository in &meta.repositories {
        let arch = if repository.arch.is_empty() {
            "-".to_string()
        } else {
            repository.arch.join(", ")
        };
        let paths = if repository.paths.is_empty() {
            "-".to_string()
        } else {
            repository
                .paths
                .iter()
                .map(|(project, repository)| format!("{project}/{repository}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        lines.push(format!(
            "repository {}: arch {}; paths {}",
            repository.name, arch, paths
        ));
    }
    lines.join("\n")
}

fn render_package_meta(meta: &PackageMeta) -> String {
    let mut lines = vec![
        format!("name: {}", meta.name),
        format!("project: {}", meta.project),
    ];
    if let Some(title) = &meta.title {
        lines.push(format!("title: {}", strip_terminal_controls_marked(title)));
    }
    if let Some(description) = &meta.description {
        lines.push(format!(
            "description: {}",
            strip_terminal_controls_marked(description)
        ));
    }
    if let Some(url) = meta_url_for_show(&meta.url) {
        lines.push(format!("url: {url}"));
    }
    if let Some(scmsync) = meta_url_for_show(&meta.scmsync) {
        lines.push(format!("scmsync: {scmsync}"));
    }
    if let Some(releasename) = &meta.releasename {
        lines.push(format!("releasename: {releasename}"));
    }
    if let Some((project, package)) = &meta.devel {
        lines.push(format!("devel: {project}/{package}"));
    }
    lines.extend(render_named_roles("person", &meta.persons));
    lines.extend(render_named_roles("group", &meta.groups));
    for flag in &meta.build {
        let mut line = format!("build: {}", if flag.enabled { "enable" } else { "disable" });
        if let Some(repository) = &flag.repository {
            line.push_str(&format!(" repository={repository}"));
        }
        if let Some(arch) = &flag.arch {
            line.push_str(&format!(" arch={arch}"));
        }
        lines.push(line);
    }
    lines.join("\n")
}

/// Confirm the package reports git-backed and tracks `branch`,
/// by re-reading the package meta and the package's
/// `_scmsync.obsinfo` — the server's records, not the URL just
/// written. The obsinfo is read first and the meta last: the
/// obsinfo URL is the last synced repo — the backend rewrites
/// obsinfo on every sync, so a concurrent convert's sync lets
/// the loser pass the obsinfo check against its own snapshot —
/// while the meta's `<scmsync>` is the wired repo, so reading
/// it last catches a winner wire that landed between the two
/// reads. Two converts of one package pass the
/// pre-wire re-check together; the package-meta guard then
/// narrows the wire race to its guard-read-to-PUT transit: a
/// winner wire the loser's guard re-read observes conflicts on
/// the scmsync field and the loser fails at the wire as
/// became-git-backed, so exactly one wins in practice. A loser
/// whose wire lands inside that transit still overwrites, and
/// the convert whose repo is then not the wired one fails here
/// — once the winner's wire has landed — instead of reporting
/// success for a repo the package does not sync from. A loser
/// whose confirm meta read completes before the winner's wire
/// lands still succeeds: the remaining window is the sync lag
/// against the push time, since the backend must sync the
/// loser before the winner finishes its push and wire. The obsinfo read takes
/// `None` for the meta scmsync on purpose: passing the written
/// URL would short-circuit the read and return it unverified,
/// so the branch check would never run. The synced commit need
/// not be the pushed head itself: a newer commit can land
/// between the poll breaking and this re-read, so the commit
/// check applies the poll's `is_current` — the pushed head or a
/// descendant of it. The URL and the commit come from one
/// obsinfo snapshot: the commit is parsed from the same body the
/// URL check read, never a second GET — a winner's wire landing
/// between two reads would pass the URL check against the
/// loser's repo and the commit check against the loser's
/// still-synced commit. A wire landing after the single snapshot
/// is unavoidable check-then-report, but the two-read gap closes
/// in practice, not by construction. The commit is gated to
/// a full SHA first: a non-SHA server value is malformed data,
/// never an acceptance.
#[allow(clippy::too_many_arguments)]
fn confirm_convert_sync(
    client: &ObsClient,
    project: &str,
    package: &str,
    branch: &str,
    synced: &str,
    pushed_head: &str,
    expected_scmsync: &str,
    is_current: &dyn Fn(&str) -> bool,
) -> Result<(), GeectlError> {
    // The obsinfo read comes first and the meta read last: the
    // meta is the durable wire record, so reading it last means
    // a winner wire landing before the final read is caught —
    // the obsinfo check catches a wire that landed before its
    // read, the meta check catches one that landed between the
    // two reads. The old order (meta first, then obsinfo) let a
    // wire landing between them pass both checks: the meta saw
    // the loser, the obsinfo the pre-sync loser. The backend
    // rewrites `_scmsync.obsinfo` on every sync, so the obsinfo
    // check names the last synced repo, not the wired one.
    let body = match client.package_scmsync_with_obsinfo(None, project, package)? {
        Some((url, body)) => {
            if url != expected_scmsync {
                return Err(git_backed_refusal(
                    project,
                    package,
                    "became git-backed while converting",
                    &url,
                ));
            }
            body
        }
        None => {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the sync landed (synced commit {synced}), but {project}/{package} no longer reports a scmsync URL"
                ),
            ));
        }
    };
    // The meta is the durable wire record and the last read: a
    // winner wire landing between the obsinfo read and this read
    // names the winner here, so the lost race fails instead of
    // proceeding as success. A meta without a scmsync is no
    // evidence either way: the obsinfo checks above already
    // established the sync record names this convert's repo.
    if let Some(url) = client
        .package_meta(project, package)?
        .scmsync
        .filter(|url| !url.trim().is_empty())
        && url != expected_scmsync
    {
        return Err(git_backed_refusal(
            project,
            package,
            "became git-backed while converting",
            &url,
        ));
    }
    // The tracked branch: the `trackingbranch:` line when the
    // scmsync pins a revision (the SLFO shape), else the
    // `revision:` line when it names a branch rather than a commit
    // (the plain `url#branch` shape — the backend writes no
    // `trackingbranch:` line there, so demanding one refuses every
    // branch-tracking sync). When neither names a branch, the
    // branch cannot be confirmed from obsinfo, and the commit
    // check below is the proof the sync landed on the pushed head.
    let tracked = body
        .as_deref()
        .and_then(parse_obsinfo_tracking_branch)
        .or_else(|| {
            body.as_deref()
                .and_then(parse_obsinfo_revision)
                .filter(|revision| !looks_like_full_commit_sha(revision))
        });
    match tracked {
        Some(tracking) if tracking == branch => {}
        Some(tracking) => {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "{project}/{package} synced head {synced} but tracks branch {tracking} instead of {branch}"
                ),
            ));
        }
        None => {}
    }
    // The poll broke on a current commit, but the confirm checks
    // the synced commit from the same obsinfo snapshot the URL
    // check read, so the confirmation is against live state, not
    // the poll's last read — and one read cannot straddle a wire
    // change. A newer commit can land between the poll breaking
    // and this read, so the check applies the poll's
    // `is_current` — the pushed head or a descendant of it —
    // rather than demanding the exact pushed head. The commit is
    // a full SHA first: a non-SHA server value is malformed data
    // and fails closed, never an acceptance.
    match body.as_deref().and_then(parse_obsinfo_commit) {
        Some(commit) if looks_like_full_commit_sha(&commit) && is_current(&commit) => {}
        Some(commit) if !looks_like_full_commit_sha(&commit) => {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "{project}/{package} reports a malformed synced commit {commit:?}: expected a full commit SHA"
                ),
            ));
        }
        Some(commit) => {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "{project}/{package} synced commit {commit}, which is neither the pushed head {pushed_head} nor a descendant of it"
                ),
            ));
        }
        None => {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the sync landed (synced commit {synced}), but {project}/{package} reports no synced commit"
                ),
            ));
        }
    }
    Ok(())
}

/// How long the initial sync may take to land after the
/// scmsync wire: the scmsync harness waits 180s for a first sync,
/// and the first fetch of a new repo is slower than the re-syncs
/// the working-copy push polls for (60s), so the leaf waits on
/// the harness's value.
const CONVERT_SYNC_TIMEOUT: Duration = Duration::from_secs(180);
/// How often the sync poll re-reads `_scmsync.obsinfo`: the
/// harness's 10s.
const CONVERT_SYNC_POLL: Duration = Duration::from_secs(10);

#[allow(clippy::too_many_arguments)]
fn convert_to_gitea_push_and_wire(
    client: &ObsClient,
    gitea: &GiteaClient<'_>,
    project: &str,
    package: &str,
    branch: &str,
    clone_url: &str,
    scmsync_base: Option<&str>,
    token: &SecretValue,
    root: &Path,
    force: bool,
    dry_run: &DryRun,
) -> Result<(String, String, f64), GeectlError> {
    // The clone URL is server data: pin it to this client's
    // Gitea host and reject `?`/`#` — a `#` would truncate the
    // scmsync URL built from it, and a `?` query could carry a
    // trackingbranch that overrides the branch. The token header
    // is scoped to this host already; this pins the push and the
    // wire to it too. The parse also refuses a non-http(s)
    // scheme, so no `ext::` transport reaches git.
    if clone_url.contains('?') || clone_url.contains('#') {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected Gitea clone URL for the created repository: {}",
                crate::url::sanitize_url_for_error(clone_url)
            ),
        ));
    }
    let parsed = parse_scmsync_url(clone_url)?;
    let scheme = if gitea.base_url().starts_with("https://") {
        "https"
    } else {
        "http"
    };
    if !parsed
        .authority
        .eq_ignore_ascii_case(&normalize_authority(gitea.authority(), scheme))
    {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "the Gitea clone URL {} is on another host; this client is configured for {}",
                crate::url::sanitize_url_for_error(clone_url),
                gitea.base_url()
            ),
        ));
    }
    let scmsync_url = convert_scmsync_url(clone_url, scmsync_base, branch)?;
    // Build the git repo and push the source. The commit uses the
    // configured identity, or the synthesized pair when no
    // identity is configured anywhere — passed per-invocation,
    // never written into the fresh repo's config. The token goes
    // into the push's environment as a scoped header, never into
    // argv.
    let git =
        |subcommand: &str, args: &[&str], env: &[(&str, &str)]| -> Result<String, GeectlError> {
            let output = run_git(root, subcommand, args, env)?;
            if output.success {
                Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
            } else {
                Err(git_error(subcommand, &output.stderr))
            }
        };
    // `--initial-branch=` carries the branch as a value, never
    // as a bare argument: a branch starting with `-` cannot parse
    // as an init option. The validator rejects one anyway; this
    // is the second half of the defense.
    let branch_arg = format!("--initial-branch={branch}");
    git("init", &[&branch_arg], &[])?;
    // `-f`: a shipped `.gitignore` matching the package's own
    // source would otherwise silently drop files from the push.
    git("add", &["-A", "-f"], &[])?;
    // The commit carries the resolved identity for this one
    // invocation only: nothing is written into the fresh repo's
    // config, so no later commit there inherits it.
    let identity = commit_identity(root)?;
    git_with_identity(
        root,
        &identity,
        "commit",
        &["-m", &format!("Convert {project}/{package} to git-backed")],
        &[],
    )?;
    let head = git("rev-parse", &["HEAD"], &[])?;
    git("remote", &["add", "origin", clone_url], &[])?;
    let auth = GiteaAuth {
        token: Some(token),
        url: gitea.base_url(),
        ssh_key: None,
    };
    let mut header = String::new();
    let mut key = String::new();
    let mut env = token_env(&auth, &mut header, &mut key);
    env.push(("GIT_ALLOW_PROTOCOL", "http:https"));
    // The `--` keeps the branch a refspec, never an option: a
    // branch starting with `-` cannot parse as a push option
    // (and the validator rejects one anyway).
    git("push", &["--no-verify", "origin", "--", branch], &env)?;
    // Wire the package to sync from the new repo: the same
    // scmsync write `set-package-meta --scmsync` performs, so
    // the merge (keeping title, description, persons) and the
    // devel-project write guard behave identically.
    let flags = PackageMetaFlags {
        title: None,
        description: None,
        url: None,
        scmsync: Some(scmsync_url.clone()),
        releasename: None,
        devel_project: None,
        devel_package: None,
        add_person: Vec::new(),
        remove_person: Vec::new(),
    };
    // The meta is re-read immediately before the merge: the read
    // at the top of the conversion is tens of seconds old by now,
    // and a concurrent edit merged over it would silently revert,
    // while a concurrent scmsync wire would bypass the git-backed
    // re-check. A package that became git-backed since the first
    // read is refused here, not wired over.
    let (snapshot, fresh) = client.read_package_meta(project, package)?;
    if let Some((url, _)) =
        client.package_scmsync_with_obsinfo(fresh.scmsync.clone(), project, package)?
    {
        return Err(git_backed_refusal(
            project,
            package,
            "became git-backed while converting",
            &url,
        ));
    }
    let merged = merge_package_meta(&fresh, &flags)?;
    let bypass = DevelGuardBypass::from_flag(force);
    if let Err(err) =
        client.set_package_meta_from_snapshot(project, package, &merged, dry_run, bypass, &snapshot)
    {
        return Err(translate_convert_wire_error(
            client,
            project,
            package,
            &scmsync_url,
            err,
        ));
    }
    // The synced commit is the pushed head, or a descendant of
    // it: a newer commit pushed to the same branch while the poll
    // waits is what the backend fetches on its first sync. The
    // check fetches the branch tip, then asks git whether the
    // pushed head is the synced commit's ancestor; any failure
    // (fetch, merge-base) is "not yet", never false success.
    // The poll gates the value to a full SHA before calling this
    // check, so no server-provided symbolic or option-shaped
    // value reaches `merge-base` here.
    let is_current = |synced: &str| -> bool {
        if synced == head.as_str() {
            return true;
        }
        git("fetch", &["origin", branch], &env).is_ok()
            && git("merge-base", &["--is-ancestor", head.as_str(), synced], &[]).is_ok()
    };
    let (lag_secs, synced) = convert_poll_sync(
        client,
        project,
        package,
        &head,
        &scmsync_url,
        &is_current,
        CONVERT_SYNC_TIMEOUT,
        CONVERT_SYNC_POLL,
    )?;
    confirm_convert_sync(
        client,
        project,
        package,
        branch,
        &synced,
        &head,
        &scmsync_url,
        &is_current,
    )?;
    Ok((synced, scmsync_url, lag_secs))
}

/// Wait for the OBS side to sync the pushed head, polling every
/// `poll` until `timeout`. A sync read that fails (the obsinfo
/// file does not exist until the first sync lands) is "not yet",
/// not a failure: only the timeout fails, naming the last read
/// error when there is one — or the last synced commit, when the
/// OBS side synced a commit that is not the pushed head. A poll
/// that keeps seeing a non-current commit re-reads the scmsync
/// URL: when it names another repository, a concurrent convert
/// overwrote this convert's wire, and the poll fails fast as
/// became-git-backed instead of burning the full timeout. The
/// timeout and interval are parameters so the timeout error is
/// unit-testable with short values; the production call passes
/// the real constants.
///
/// The synced commit need not be the pushed head itself: a newer
/// commit pushed to the same branch while the poll waits is what
/// the backend fetches on its first sync, so the poll accepts any
/// synced commit `is_current` names — the pushed head or a
/// descendant of it — and returns the synced commit, so the
/// confirmation and the result report what OBS actually has, not
/// the head the convert pushed. A synced commit that is neither
/// (an unrelated or older head) keeps polling until the timeout.
/// A fetch or ancestry failure inside `is_current` is "not yet",
/// never false success: the poll only breaks on a commit the
/// check proved current. The synced commit is a full SHA first:
/// a server value that is not one — a branch name, an
/// abbreviation, an option-shaped string — is "not yet", never
/// an acceptance, so no server value flows verbatim into the
/// ancestry check.
#[allow(clippy::too_many_arguments)]
fn convert_poll_sync(
    client: &ObsClient,
    project: &str,
    package: &str,
    head: &str,
    expected_scmsync: &str,
    is_current: &dyn Fn(&str) -> bool,
    timeout: Duration,
    poll: Duration,
) -> Result<(f64, String), GeectlError> {
    convert_poll_sync_with_clock(
        client,
        project,
        package,
        head,
        expected_scmsync,
        is_current,
        timeout,
        poll,
        &Instant::now,
        &std::thread::sleep,
    )
}

/// [`convert_poll_sync`] with the clock and sleep injected, so
/// deadline schedules are driven deterministically in tests
/// instead of racing real sleeps against the deadline.
#[allow(clippy::too_many_arguments)]
fn convert_poll_sync_with_clock(
    client: &ObsClient,
    project: &str,
    package: &str,
    head: &str,
    expected_scmsync: &str,
    is_current: &dyn Fn(&str) -> bool,
    timeout: Duration,
    poll: Duration,
    now: &dyn Fn() -> Instant,
    sleep: &dyn Fn(Duration),
) -> Result<(f64, String), GeectlError> {
    let started = now();
    let deadline = started + timeout;
    let mut last_err: Option<String>;
    let mut last_seen: Option<String> = None;
    let synced = loop {
        let read = client.scmsync_commit(project, package);
        // The wait before the next read, floored by any named
        // `Retry-After` on either read below. Admission is
        // the shared cadence decision: a headerless 429, an
        // unusable header, or a wait past the cap returns
        // that error at once instead of re-reading sooner
        // than the server asked.
        let mut wait = poll;
        let mut named_wait: Option<Duration> = None;
        match &read {
            Ok(Some(commit)) if looks_like_full_commit_sha(commit) && is_current(commit) => {
                break commit.clone();
            }
            Ok(Some(commit)) if looks_like_full_commit_sha(commit) => {
                last_err = None;
                last_seen = Some(commit.clone());
            }
            Ok(_) => last_err = None,
            Err(err) => {
                let Some(admitted) =
                    crate::http::cadence_retry_delay(err.retry_after_signal(), err.kind(), poll)
                else {
                    return Err(err.clone());
                };
                wait = wait.max(admitted);
                named_wait = err.retry_after();
                last_err = Some(err.to_string());
            }
        }
        // Fail fast when the package is wired to another repo: a
        // concurrent convert overwrote this convert's wire, so the
        // OBS side syncs the winner's head and this poll would
        // otherwise burn the full timeout before failing. The
        // check runs only on the failure path — a read that
        // succeeded without a current commit — and only a
        // successful re-read naming another URL fails: a failed
        // or absent re-read keeps polling, except a throttling
        // re-read, which the admission above applies to like
        // the primary read. The success path is untouched: a
        // current commit breaks above, before this check, so
        // the wire is never re-read on success.
        if read.is_ok() {
            match client.package_scmsync_with_obsinfo(None, project, package) {
                Ok(Some((url, _))) if url != expected_scmsync => {
                    return Err(git_backed_refusal(
                        project,
                        package,
                        "became git-backed while converting",
                        &url,
                    ));
                }
                Ok(_) => {}
                Err(err) => {
                    let Some(admitted) = crate::http::cadence_retry_delay(
                        err.retry_after_signal(),
                        err.kind(),
                        poll,
                    ) else {
                        return Err(err);
                    };
                    wait = wait.max(admitted);
                    named_wait = named_wait.max(err.retry_after());
                    last_err = Some(err.to_string());
                }
            }
        }
        let remaining = deadline.saturating_duration_since(now());
        if named_wait.is_some_and(|named| named > remaining) {
            // The named wait itself cannot fit before the
            // deadline (the poll floor alone never triggers
            // this): sleep out the remainder and time out
            // without another request — a clipped sleep
            // followed by a read would re-ask sooner than
            // the server asked, and the timeout's wire
            // re-read would too, so it is skipped here.
            sleep(remaining);
            return Err(convert_poll_timeout(
                client,
                project,
                package,
                head,
                expected_scmsync,
                timeout,
                &last_seen,
                &last_err,
                false,
            ));
        }
        if remaining.is_zero() {
            return Err(convert_poll_timeout(
                client,
                project,
                package,
                head,
                expected_scmsync,
                timeout,
                &last_seen,
                &last_err,
                true,
            ));
        }
        sleep(wait.min(remaining));
    };
    Ok((
        (now().duration_since(started).as_secs_f64() * 10.0).round() / 10.0,
        synced,
    ))
}

/// The convert poll's timeout error: names the last commit
/// the OBS side did sync, when it synced one that is not
/// the pushed head, else the last read error.
#[allow(clippy::too_many_arguments)]
fn convert_poll_timeout(
    client: &ObsClient,
    project: &str,
    package: &str,
    head: &str,
    expected_scmsync: &str,
    timeout: Duration,
    last_seen: &Option<String>,
    last_err: &Option<String>,
    reread_wire: bool,
) -> GeectlError {
    // The timeout names the last commit the OBS side did
    // sync, when it synced one that is not the pushed
    // head: "never synced" and "synced something else"
    // need different fixes. "Synced something else"
    // splits again: a package wired to another
    // repository, where re-triggering the sync only
    // re-syncs the other repo's head, so its remediation
    // names the orphan repo instead — and a package
    // wired to this repository that synced an unexpected
    // commit, where the fix is re-pushing the head. The
    // last-seen commit alone cannot tell them apart —
    // the fail-fast re-reads may have failed or gone
    // stale — so the arm re-reads the wire once more at
    // timeout time and names the orphan repo only when
    // the wire names another repo.
    let (message, remediation) = match (&last_seen, &last_err) {
        (Some(seen), _) => {
            let message = match last_err {
                Some(last) => format!(
                    "the push landed (head {head}), but the OBS side did not sync it within {} seconds; last synced commit {seen}, not the pushed head; the last sync read failed: {last}",
                    timeout.as_secs()
                ),
                None => format!(
                    "the push landed (head {head}), but the OBS side did not sync it within {} seconds; last synced commit {seen}, not the pushed head",
                    timeout.as_secs()
                ),
            };
            // The wire is re-checked at timeout time: the
            // fail-fast re-reads run only on successful
            // reads, so a foreign wire can reach this arm
            // when every re-read failed — and a wire that
            // still names this repo reaches it whenever a
            // foreign commit landed on the repo mid-poll.
            // Only a re-read naming another repo earns the
            // orphan remediation; a wire naming this repo,
            // no scmsync info at all, or a re-read that
            // fails means the package synced an unexpected
            // commit on this repository, so the fix is
            // re-pushing the head.
            let wired_elsewhere = reread_wire
                && matches!(
                    client.package_scmsync_with_obsinfo(None, project, package),
                    Ok(Some((url, _))) if url != expected_scmsync
                );
            let remediation = if wired_elsewhere {
                format!(
                    "the OBS side synced commit {seen}, not the pushed head {head}: the package is wired to another repository; delete the created repository instead of re-triggering the sync"
                )
            } else {
                format!(
                    "the OBS side synced commit {seen}, not the pushed head {head}: the package synced an unexpected commit on this repository; re-push the head and re-trigger the sync with `geectl --live service trigger {project} {package}`"
                )
            };
            (message, remediation)
        }
        (_, Some(last)) => (
            format!(
                "the push landed (head {head}), but the OBS side did not sync it within {} seconds; the last sync read failed: {last}",
                timeout.as_secs()
            ),
            format!(
                "the package is already wired to the repository; re-trigger the sync with `geectl --live service trigger {project} {package}`"
            ),
        ),
        (_, None) => (
            format!(
                "the push landed (head {head}), but the OBS side did not sync it within {} seconds",
                timeout.as_secs()
            ),
            format!(
                "the package is already wired to the repository; re-trigger the sync with `geectl --live service trigger {project} {package}`"
            ),
        ),
    };
    GeectlError::new(ErrorKind::Timeout, message).with_remediation(remediation)
}

/// Convert an existing OBS package to a git-backed (Gitea)
/// package: create the repo, push the package's source to it,
/// wire the package scmsync to it, and wait for the OBS side to
/// sync the pushed head. The repo is created under the token
/// owner's account, with the package name unless `--repo` says
/// otherwise, and the source lands on `--branch` (`main`). The
/// OBS source stays the sync target: OBS keeps the files,
/// synced from Gitea. In dry-run only the plan is recorded — no
/// server is read — and the result carries the planned values
/// with the outcome fields null. When a step after the repo
/// creation fails, the created repo stays behind, and the error
/// names it: delete it, or re-run with `--repo`.
/// The org side of a convert, resolved in the pre-check
/// before any side effect: the team the devel maintainers land
/// in, and their Gitea logins.
#[derive(Debug)]
struct ConvertOrgSetup {
    team: String,
    members: Vec<String>,
}

/// The `--org` pre-check: the org exists, the caller is an org
/// owner, and every devel maintainer of the converted package
/// maps to a Gitea login. Team creation and member adds are
/// owner rights — a member of an admin team is not an owner —
/// so the check verifies membership in the owner team, not an
/// admin grant. Every refusal names the failure and the fix,
/// and runs before any side effect: the org-missing, not-a-
/// member, and not-an-owner cases are distinguishable, not one
/// generic auth failure.
fn convert_org_precheck(
    client: &ObsClient,
    gitea: &GiteaClient<'_>,
    org: &str,
    project: &str,
    package: &str,
    repo: &str,
    force: bool,
) -> Result<ConvertOrgSetup, GeectlError> {
    let team = format!("{repo}-maintainers");
    if !force {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "converting into organization {org} creates team {team} and grants its members write access to the new repository; pass --force to confirm"
            ),
        ));
    }
    // The team name and its description are derived from the repo
    // name, so they are validated here, before any server read:
    // both fail in `team_create`, after the repo is created.
    validate_convert_org_team(org, repo)?;
    if let Err(err) = gitea.org_get(org) {
        if err.kind() == ErrorKind::NotFound {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "organization {org} does not exist (or is not visible to the token owner); nothing was created: create the organization first, pass an existing organization, or omit --org for a repository under the token owner's account"
                ),
            ));
        }
        return Err(err);
    }
    let teams = gitea.team_list(org).map_err(|err| {
        if err.kind() == ErrorKind::AuthFailed {
            GeectlError::new(
                ErrorKind::AuthFailed,
                format!(
                    "cannot list the teams of organization {org}: the token owner is not a member of the organization, or the token lacks the organization scope; an organization member must run the conversion"
                ),
            )
        } else {
            err
        }
    })?;
    let owners = match teams
        .iter()
        .find(|t| t.permission == GiteaAccessMode::Owner)
    {
        Some(team) => team,
        None => {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "organization {org} has no owner team; the organization is not usable for a shared conversion"
                ),
            ));
        }
    };
    let me = gitea.current_user_login()?;
    let owner_members = gitea.team_list_members(owners.id)?;
    if !owner_members
        .iter()
        .any(|m| m.login.eq_ignore_ascii_case(&me))
    {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "the token owner {me} is not an owner of organization {org}: creating the maintainers team and adding members are owner rights; an organization owner must run the conversion"
            ),
        ));
    }
    // A same-named team is reused only when it grants exactly
    // the scope the conversion creates: refusing here, before
    // any side effect, keeps a team that grants too little or
    // too much from orphaning a repo the error never names. The
    // setup keeps the same check as a backstop against a team
    // changed between the pre-check and the setup.
    let existing = teams.iter().find(|t| t.name.eq_ignore_ascii_case(&team));
    if let Some(existing) = existing
        && let Some(reason) = team_reuse_refusal(existing)
    {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "team {team} already exists in organization {org} and cannot be reused for the conversion: {reason}"
            ),
        ));
    }
    let members = convert_org_maintainers(client, gitea, project, package)?;
    // A reused team may already hold members outside the resolved
    // maintainers: attaching the repo would silently grant them
    // write on it. Refusing here, before the repo is created,
    // names them; the setup re-checks as a backstop against
    // members added between the pre-check and the setup.
    if let Some(existing) = existing {
        let current = gitea.team_list_members(existing.id)?;
        let outsiders: Vec<&str> = current
            .iter()
            .filter(|m| {
                !members
                    .iter()
                    .any(|member| member.eq_ignore_ascii_case(&m.login))
            })
            .map(|m| m.login.as_str())
            .collect();
        if !outsiders.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "team {team} already exists in organization {org} with members {} who are not maintainers of {project}/{package}: reusing it would grant them write access to the new repository {org}/{repo}; remove them from the team, or convert with a different --repo so a fresh team is created",
                    outsiders.join(", ")
                ),
            ));
        }
    }
    Ok(ConvertOrgSetup { team, members })
}

/// The devel maintainers of the converted package, resolved to
/// Gitea logins: persons with the maintainer role, plus the
/// members of groups with the maintainer role. Every login is
/// verified to exist on Gitea before anything is created — a
/// login with no Gitea account fails closed listing every
/// unmapped name, never silently dropped from the team. A
/// package with no OBS maintainers refuses too: a shared-org
/// repo with nobody to maintain it is a single-owner repo by
/// another name.
fn convert_org_maintainers(
    client: &ObsClient,
    gitea: &GiteaClient<'_>,
    project: &str,
    package: &str,
) -> Result<Vec<String>, GeectlError> {
    let owners = client.owners(project, package)?;
    let mut logins: Vec<String> = Vec::new();
    for owner in &owners {
        for person in owner.persons.iter().filter(|p| p.role == "maintainer") {
            if !logins.iter().any(|l| l.eq_ignore_ascii_case(&person.name)) {
                logins.push(person.name.clone());
            }
        }
        for group in owner.groups.iter().filter(|g| g.role == "maintainer") {
            for member in client.group_members(&group.name)? {
                if !logins.iter().any(|l| l.eq_ignore_ascii_case(&member)) {
                    logins.push(member);
                }
            }
        }
    }
    if logins.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "package {project}/{package} has no OBS maintainers to copy into an organization team; nothing was created"
            ),
        ));
    }
    let mut unmapped: Vec<String> = Vec::new();
    let mut invalid: Vec<String> = Vec::new();
    let mut members: Vec<String> = Vec::new();
    for login in logins {
        match gitea.user_get(&login) {
            Ok(user) => members.push(user.login),
            Err(err) if err.kind() == ErrorKind::NotFound => unmapped.push(login),
            // A login Gitea refuses on charset is not a missing
            // account: it can never be one. It joins the report
            // instead of aborting the loop, so the operator gets
            // the full list in one error.
            Err(err) if err.kind() == ErrorKind::InvalidInput => invalid.push(login),
            Err(err) => return Err(err),
        }
    }
    if !unmapped.is_empty() || !invalid.is_empty() {
        let mut reasons: Vec<String> = Vec::new();
        if !unmapped.is_empty() {
            reasons.push(format!("no Gitea account for {}", unmapped.join(", ")));
        }
        if !invalid.is_empty() {
            reasons.push(format!(
                "invalid Gitea user names: {} (an OBS login Gitea refuses — correct the OBS maintainership to a login Gitea accepts)",
                invalid.join(", ")
            ));
        }
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "cannot copy the maintainers of {project}/{package} into an organization team: {}; nothing was created: create the missing Gitea accounts, or correct the OBS maintainership",
                reasons.join("; ")
            ),
        ));
    }
    Ok(members)
}

/// The description a convert team is created with: the org and
/// repo it maintains. One place, so the pre-check validates the
/// same string the setup sends — a description over the limit
/// fails in `team_create`, after the repo is created.
fn convert_org_team_description(org: &str, repo: &str) -> String {
    format!("Maintainers of {org}/{repo}")
}

/// Validate the derived maintainers-team name and description for
/// an org convert: both are derived from the repo (and org) name,
/// and both fail in `team_create`, after the repo is created.
/// Pure — no server read — so the dry-run path calls it too,
/// instead of planning a team name the live run would refuse.
fn validate_convert_org_team(org: &str, repo: &str) -> Result<(), GeectlError> {
    let team = format!("{repo}-maintainers");
    if let Err(err) = validate_gitea_team_name(&team) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "{err}; the team name is derived from the repo name ({team}), so pass a shorter --repo"
            ),
        ));
    }
    let description = convert_org_team_description(org, repo);
    if description.chars().count() > GITEA_TEAM_DESCRIPTION_MAX_LEN {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "the maintainers team for repository {org}/{repo} cannot be created: its description is over {GITEA_TEAM_DESCRIPTION_MAX_LEN} characters; pass a shorter --repo or a shorter --org"
            ),
        ));
    }
    Ok(())
}

/// Why a same-named team cannot be reused for the conversion, and
/// how to fix it — when it cannot. The scope the conversion
/// creates is write on the repo code only: no access to every org
/// repo, no repo creation, no admin or owner. A team granting
/// less refuses (the maintainers could not push); a team granting
/// more refuses too (reusing it would hand the maintainers more
/// than the confirmed write). The team list reports `none` for
/// read and write teams alike, so the per-unit grant in
/// `units_map` decides the level — but only admin and owner teams
/// report their level at the top, so an admin or owner level
/// refuses even when the unit grant reads write.
fn team_reuse_refusal(team: &GiteaTeam) -> Option<String> {
    if team.includes_all_repositories {
        return Some(
            "it has access to every repository of the organization; narrow it to the new repository, or rename it"
                .to_string(),
        );
    }
    if team.can_create_org_repo {
        return Some(
            "it can create repositories in the organization; take away repo creation, or rename it"
                .to_string(),
        );
    }
    match team.permission {
        GiteaAccessMode::Admin => {
            return Some(
                "it has admin access; narrow it to write access on the repository code, or rename it"
                    .to_string(),
            );
        }
        GiteaAccessMode::Owner => {
            return Some(
                "it has owner access; narrow it to write access on the repository code, or rename it"
                    .to_string(),
            );
        }
        GiteaAccessMode::Unknown(ref level) => {
            return Some(format!(
                "it reports an unknown access level {level}; narrow it to write access on the repository code, or rename it"
            ));
        }
        _ => {}
    }
    match team.units_map.get("repo.code") {
        Some(GiteaAccessMode::Write) => {}
        Some(GiteaAccessMode::Read) => {
            return Some(
                "it grants only read access to the repository code; grant it write access to the repository, or rename it"
                    .to_string(),
            );
        }
        Some(GiteaAccessMode::Admin) => {
            return Some(
                "it grants admin access to the repository code; narrow it to write access, or rename it"
                    .to_string(),
            );
        }
        Some(GiteaAccessMode::Owner) => {
            return Some(
                "it grants owner access to the repository code; narrow it to write access, or rename it"
                    .to_string(),
            );
        }
        Some(GiteaAccessMode::None) => {
            return Some(
                "it grants no access to the repository code; grant it write access to the repository, or rename it"
                    .to_string(),
            );
        }
        Some(GiteaAccessMode::Unknown(level)) => {
            return Some(format!(
                "it grants an unknown access level {level} to the repository code; narrow it to write access, or rename it"
            ));
        }
        None => {
            return Some(
                "it names no grant for the repository code; grant it write access to the repository, or rename it"
                    .to_string(),
            );
        }
    }
    // The created team grants write on every unit it names, so a
    // reused team must match on every unit — pinning only the
    // repo code would let an admin grant on another unit (the
    // wiki, the issues) through. A unit granting nothing (`none`,
    // or absent) is less than the created scope, so it passes.
    for (unit, mode) in &team.units_map {
        match mode {
            GiteaAccessMode::Write | GiteaAccessMode::None => {}
            GiteaAccessMode::Read => {
                return Some(format!(
                    "it grants only read access to {unit}; narrow it to write access on every unit, or rename it"
                ));
            }
            GiteaAccessMode::Admin => {
                return Some(format!(
                    "it grants admin access to {unit}; narrow it to write access on every unit, or rename it"
                ));
            }
            GiteaAccessMode::Owner => {
                return Some(format!(
                    "it grants owner access to {unit}; narrow it to write access on every unit, or rename it"
                ));
            }
            GiteaAccessMode::Unknown(level) => {
                return Some(format!(
                    "it grants an unknown access level {level} to {unit}; narrow it to write access on every unit, or rename it"
                ));
            }
        }
    }
    None
}

/// The failure of a team-setup step before the team is resolved:
/// the repo already exists by then, so the error names it and the
/// recovery — a bare server error would orphan it.
fn team_setup_error(team: &str, org: &str, repo: &str, err: &GeectlError) -> GeectlError {
    GeectlError::new(
        err.kind(),
        format!(
            "conversion failed while setting up team {team} for Gitea repository {org}/{repo}: {err}; delete the repository {org}/{repo} and re-run with the same --repo (a re-run with the same --repo retries the team setup; a different --repo creates a second team and leaves the first team as it was)"
        ),
    )
    .with_status_opt(err.status())
.with_retry_after_signal(err.retry_after_signal())
}

/// The failure of a team-setup step after the team is resolved:
/// like `team_setup_error`, plus whether this run created the
/// team, so the operator knows whether to delete it too.
fn team_setup_failure(
    team: &str,
    org: &str,
    repo: &str,
    created: bool,
    err: &GeectlError,
) -> GeectlError {
    GeectlError::new(
        err.kind(),
        format!(
            "conversion failed while setting up team {team} for Gitea repository {org}/{repo}: {err}; {}; or delete the repository and re-run with the same --repo (a re-run with the same --repo reuses an existing team and adds only the missing members; a different --repo creates a second team and leaves the first team as it was)",
            if created {
                format!("delete the repository and the team {team}")
            } else {
                format!("the team {team} already existed before this run")
            },
        ),
    )
    .with_status_opt(err.status())
.with_retry_after_signal(err.retry_after_signal())
}

/// Create (or reuse) the maintainers team for the new repo and
/// attach the repo and the resolved members, and return the
/// team's id, whether this run created it, and the members it
/// holds afterwards. The team is found by name, so a re-run
/// reuses it and adds only the missing members — no duplicate
/// team. The repo attach and member adds need the convert's
/// `--force`: both grant access, and the pre-check already
/// refused a conversion without it. The members are listed
/// before the attach: a reused team may already hold members
/// outside the resolved maintainers, and attaching the repo
/// would silently grant them write on it.
fn convert_org_team_setup(
    gitea: &GiteaClient<'_>,
    org: &str,
    repo: &str,
    setup: &ConvertOrgSetup,
    force: bool,
    dry_run: &DryRun,
) -> Result<(i64, bool, Vec<String>), GeectlError> {
    let teams = gitea
        .team_list(org)
        .map_err(|err| team_setup_error(&setup.team, org, repo, &err))?;
    let (team_id, created) = match teams
        .iter()
        .find(|t| t.name.eq_ignore_ascii_case(&setup.team))
    {
        Some(team) => {
            // A same-named team is reused only when it grants
            // exactly the scope the conversion creates; the
            // pre-check already refused a team that does not, and
            // this is the backstop against a team changed since.
            if let Some(reason) = team_reuse_refusal(team) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "team {} already exists in organization {org} and cannot be reused for the conversion: {reason}; delete the repository {org}/{repo} and re-run with the same --repo",
                        setup.team
                    ),
                ));
            }
            (team.id, false)
        }
        None => {
            let created = gitea
                .team_create(
                    org,
                    &setup.team,
                    &TeamCreateOptions {
                        description: Some(convert_org_team_description(org, repo)),
                        permission: Some(GiteaAccess::Write),
                        ..Default::default()
                    },
                    force,
                    dry_run,
                )
                .map_err(|err| team_setup_error(&setup.team, org, repo, &err))?
                .ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::InternalError,
                        format!("Gitea team {} was not created", setup.team),
                    )
                })?;
            (created.id, true)
        }
    };
    // The members are listed before the attach, so a reused team
    // holding members outside the resolved maintainers refuses
    // before the repo is attached to it. The list also skips
    // members already present, so no add runs twice.
    let existing = gitea
        .team_list_members(team_id)
        .map_err(|err| team_setup_failure(&setup.team, org, repo, created, &err))?;
    let outsiders: Vec<&str> = existing
        .iter()
        .filter(|m| {
            !setup
                .members
                .iter()
                .any(|member| member.eq_ignore_ascii_case(&m.login))
        })
        .map(|m| m.login.as_str())
        .collect();
    if !outsiders.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "team {} already exists in organization {org} with members {} who are not among the resolved maintainers: reusing it would grant them write access to the new repository {org}/{repo}; remove them from the team, or convert with a different --repo so a fresh team is created; delete the repository {org}/{repo} and re-run with the same --repo",
                setup.team,
                outsiders.join(", ")
            ),
        ));
    }
    // The attach runs after the team is settled, so a failure
    // here knows whether this run created the team: the error
    // names the exact cleanup, not a guess.
    let attach = (|| -> Result<(), GeectlError> {
        gitea.team_add_repo(team_id, org, repo, force, dry_run)?;
        for member in &setup.members {
            if existing
                .iter()
                .any(|m| m.login.eq_ignore_ascii_case(member))
            {
                continue;
            }
            gitea.team_add_member(team_id, member, force, dry_run)?;
        }
        Ok(())
    })();
    if let Err(err) = attach {
        return Err(team_setup_failure(&setup.team, org, repo, created, &err));
    }
    // The members the team holds now: the members it already had
    // plus the resolved maintainers, in server spelling where the
    // team already had them. The result reports this list, not
    // the resolved one, so the audit sees the team's actual
    // membership rather than the plan.
    let mut members: Vec<String> = existing.iter().map(|m| m.login.clone()).collect();
    for member in &setup.members {
        if !members.iter().any(|m| m.eq_ignore_ascii_case(member)) {
            members.push(member.clone());
        }
    }
    Ok((team_id, created, members))
}

/// The note and recovery for a failure after the repo creation:
/// which team was set up, and what the operator does next. A
/// sync timeout already names its fix (re-trigger the sync): the
/// package is already wired, so deleting the repo or re-running
/// with --repo does not converge — a re-run refuses as already
/// git-backed either way — and the timeout's remediation wins.
/// A became-git-backed failure is the concurrent-convert loser:
/// the package is wired to the winner's repo, so the recovery
/// names the wired repo and the orphan repo to delete, and never
/// suggests the re-run — a re-run refuses as already git-backed.
/// Any other failure keeps the delete/re-run recovery. Pure, so
/// it is unit-testable.
fn convert_push_wire_recovery(
    err: &GeectlError,
    org_team: &Option<(String, Vec<String>, bool)>,
) -> (String, String) {
    let (team_note, recovery) = match org_team {
        Some((team, _, true)) => (
            format!(" and team {team}"),
            format!(
                "delete the repository and the team {team}, or delete the repository and re-run with the same --repo (a different --repo creates a second team and leaves the first team as it was)"
            ),
        ),
        Some((team, _, false)) => (
            format!("; team {team} already existed before this run"),
            "delete the repository and re-run with the same --repo (a different --repo creates a second team and leaves the first team as it was)"
                .to_string(),
        ),
        None => (
            String::new(),
            "delete the repository, or re-run with --repo".to_string(),
        ),
    };
    // The loser of a concurrent convert: the package is wired to
    // the winner's repo, so the re-run half of the generic
    // recovery does not converge — the operator deletes the
    // orphan repo (and the team this run created, when one was
    // created) instead. The wired URL is parsed out of the
    // error's context; when the context carries none, the
    // generic recovery stands rather than a half-named one.
    if err.kind() == ErrorKind::InvalidInput
        && let Some(url) = became_git_backed_scmsync_url(&err.context)
    {
        let recovery = match org_team {
            Some((team, _, true)) => {
                format!("delete the repository and the team {team}; the package is wired to {url}")
            }
            Some((_, _, false)) => {
                format!("delete the repository; the package is wired to {url}")
            }
            None => format!("delete your orphan repository; the package is wired to {url}"),
        };
        return (team_note, recovery);
    }
    if err.kind() == ErrorKind::Timeout
        && let Some(remediation) = err.remediation_opt()
    {
        return (team_note, remediation.to_string());
    }
    (team_note, recovery)
}

/// Translate a convert wire failure: a `PackageMetaChanged`
/// from the wire write means the meta moved under the guard —
/// when the re-read scmsync now names another repo, a
/// concurrent convert won the wire and this convert is the
/// loser, reported as became-git-backed naming the winner
/// instead of a bare meta conflict. Any other failure, a
/// re-read naming this convert's own repo or none, and a
/// failed re-read all propagate the original error unchanged.
fn translate_convert_wire_error(
    client: &ObsClient,
    project: &str,
    package: &str,
    expected_scmsync: &str,
    err: GeectlError,
) -> GeectlError {
    if err.kind() != ErrorKind::PackageMetaChanged {
        return err;
    }
    match client.package_meta(project, package) {
        Ok(meta) => match meta.scmsync.filter(|url| !url.trim().is_empty()) {
            Some(url) if url != expected_scmsync => {
                git_backed_refusal(project, package, "became git-backed while converting", &url)
            }
            _ => err,
        },
        Err(_) => err,
    }
}

/// The git-backed refusal for a stored scmsync URL: the URL is a
/// stored value rendered into the error, so it sanitizes here — a
/// pre-existing credentialed value would echo verbatim otherwise
/// (plusky CR on #1255). The wire comparison uses the raw value;
/// only this rendering sanitizes. The shape is the one
/// [`became_git_backed_scmsync_url`] parses back out for the
/// recovery, so the two stay in step.
fn git_backed_refusal(project: &str, package: &str, state: &str, url: &str) -> GeectlError {
    GeectlError::new(
        ErrorKind::InvalidInput,
        format!(
            "package {project}/{package} {state} (scmsync: {}); nothing to convert",
            crate::url::sanitize_url_for_error(url)
        ),
    )
}

/// The wired scmsync URL in a became-git-backed error's context
/// (`... became git-backed while converting (scmsync: <url>);
/// nothing to convert`), when the context carries one. The
/// recovery names the wired repo, so the loser knows which repo
/// won instead of being told to re-run a convert the package
/// refuses as already git-backed. `None` when the context is
/// not a became-git-backed failure, or its shape drifted — the
/// caller then keeps the generic recovery rather than guessing.
fn became_git_backed_scmsync_url(context: &str) -> Option<&str> {
    let context = context.strip_suffix("; nothing to convert")?;
    context
        .split_once("became git-backed while converting (scmsync: ")
        .map(|(_, url)| url)
}

/// Wrap a failure after the repo creation: the error names the
/// created repo (and the team, when one was set up) and carries
/// the recovery for the failure. The re-wrap keeps the inner
/// error's remediation: without it the JSON `remediation` field
/// falls back to the kind's generic line — for a timed-out
/// convert the generic "retry" line, which does not converge (a
/// retry refuses as already git-backed) — while the working
/// re-trigger command survives only inside the long context
/// string, where a remediation-field-only consumer never looks.
/// In this path only the poll timeout carries a remediation, so
/// the re-wrap carries exactly the timeout fix. Pure, so it is
/// unit-testable.
fn convert_push_wire_wrap_error(
    err: GeectlError,
    org_team: &Option<(String, Vec<String>, bool)>,
    repo: &str,
) -> GeectlError {
    let (team_note, recovery) = convert_push_wire_recovery(&err, org_team);
    let context = format!(
        "conversion failed after creating Gitea repository {repo}{team_note}: {err}; {recovery}"
    );
    err.with_context(context)
}

/// The validated, defaulted `convert-to-gitea` names: the repo
/// (the package name when `--repo` is absent), the branch (`main`
/// when `--branch` is absent), the `org/repo` target the result
/// names, the create line's target, the description, and the
/// validated scmsync base. Derived once, so the dry-run plan and
/// the live path validate and name the same conversion.
struct ConvertNames {
    repo: String,
    branch: String,
    target: String,
    create_target: String,
    description: String,
    scmsync_base: Option<String>,
}

/// Validate the `convert-to-gitea` names and derive the defaulted
/// ones: OBS names, Gitea repo/org names, the git branch, and the
/// scmsync base (refused before anything is created: a base with
/// a path or userinfo would be string-concatenated into the
/// scmsync URL).
#[allow(clippy::too_many_arguments)]
fn convert_to_gitea_names(
    project: &str,
    package: &str,
    repo: Option<&str>,
    org: Option<&str>,
    branch: Option<&str>,
    description: Option<&str>,
    scmsync_base: Option<&str>,
) -> Result<ConvertNames, GeectlError> {
    for (label, value) in [("project", project), ("package", package)] {
        if !valid_obs_name(value) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS {label} name: {value:?}"),
            ));
        }
    }
    let repo = repo.unwrap_or(package);
    let branch = branch.unwrap_or("main");
    validate_gitea_name(repo, "repo")?;
    if let Some(org) = org {
        validate_gitea_name(org, "org")?;
    }
    validate_git_branch_name(branch)?;
    let scmsync_base = scmsync_base.map(validate_scmsync_base).transpose()?;
    // The repo the result names: with an org it is `org/repo`,
    // else the bare repo name under the token owner.
    let target = match org {
        Some(org) => format!("{org}/{repo}"),
        None => repo.to_string(),
    };
    // The create line names where the repo lands: the org path
    // when given, else the repo under the token owner's account.
    let create_target = match org {
        Some(org) => format!("{org}/{repo}"),
        None => format!("{repo} under the token owner's account"),
    };
    let description = description
        .map(str::to_string)
        .unwrap_or_else(|| format!("Converted from OBS {project}/{package}"));
    Ok(ConvertNames {
        repo: repo.to_string(),
        branch: branch.to_string(),
        target,
        create_target,
        description,
        scmsync_base,
    })
}

/// The `convert-to-gitea` dry-run plan, over local data only:
/// the names are validated and the plan notes the repo, team,
/// download, commit, scmsync, and sync wait — no client is built
/// and no server is read. The dispatch resolves the Gitea client
/// before calling it. `convert_to_gitea` delegates its
/// dry-run branch here.
#[allow(clippy::too_many_arguments)]
fn convert_to_gitea_plan(
    project: &str,
    package: &str,
    repo: Option<&str>,
    org: Option<&str>,
    branch: Option<&str>,
    description: Option<&str>,
    scmsync_base: Option<&str>,
    private: bool,
    dry_run: &DryRun,
) -> Result<CommandOutput, GeectlError> {
    let names = convert_to_gitea_names(
        project,
        package,
        repo,
        org,
        branch,
        description,
        scmsync_base,
    )?;
    let ConvertNames {
        repo,
        branch,
        target,
        create_target,
        scmsync_base,
        ..
    } = names;
    // The pre-check never runs in dry-run, so the derived
    // team name and description are validated here: without
    // it the plan would name a team the live run refuses.
    if let Some(org) = org {
        validate_convert_org_team(org, &repo)?;
    }
    dry_run.note(&format!(
        "would: create Gitea repository {create_target} ({}; default branch {branch}) (unverified: dry-run does not check the name is free)",
        if private { "private" } else { "public" }
    ));
    if let Some(org) = org {
        dry_run.note(&format!(
            "would: create team {repo}-maintainers in organization {org} with write access to the new repository (unverified: dry-run does not check the name is free)"
        ));
        dry_run.note(&format!(
            "would: copy the maintainers of {project}/{package} into team {repo}-maintainers"
        ));
    }
    dry_run.note(&format!(
        "would: download the source files of {project}/{package}"
    ));
    dry_run.note(&format!(
        "would: commit the source to branch {branch} and push it to the new repository"
    ));
    dry_run.note(&format!(
        "would: set the package scmsync of {project}/{package} to the new repository {target}#{branch}"
    ));
    if let Some(base) = &scmsync_base {
        dry_run.note(&format!(
            "would: the OBS backend fetches the scmsync repo from {base}"
        ));
    }
    dry_run.note("would: wait for the OBS sync to land");
    // The planned team is named in the result, like the live
    // one: the name is derived from the repo, so it needs no
    // server read. The members stay empty — they are only
    // known after the pre-check resolves the OBS maintainers,
    // which a dry-run never runs.
    let planned_team = org.map(|_| format!("{repo}-maintainers"));
    let empty: &[String] = &[];
    let team_arg = planned_team.as_ref().map(|name| (name.as_str(), empty));
    Ok(convert_to_gitea_result(
        project,
        package,
        &target,
        &branch,
        None,
        None,
        None,
        team_arg,
        true,
        Some(dry_run.plan()),
    ))
}

#[allow(clippy::too_many_arguments)]
fn convert_to_gitea(
    client: &ObsClient,
    gitea: &GiteaClient<'_>,
    project: &str,
    package: &str,
    repo: Option<&str>,
    org: Option<&str>,
    branch: Option<&str>,
    description: Option<&str>,
    scmsync_base: Option<&str>,
    private: bool,
    force: bool,
    dry_run: &DryRun,
) -> Result<CommandOutput, GeectlError> {
    if dry_run.enabled() {
        return convert_to_gitea_plan(
            project,
            package,
            repo,
            org,
            branch,
            description,
            scmsync_base,
            private,
            dry_run,
        );
    }
    let ConvertNames {
        repo,
        branch,
        description,
        scmsync_base,
        ..
    } = convert_to_gitea_names(
        project,
        package,
        repo,
        org,
        branch,
        description,
        scmsync_base,
    )?;
    // The push authenticates with the Gitea token, so a missing
    // token is refused before any repo is created.
    let token = gitea.bearer_token().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::MissingCredentials,
            "no Gitea token is configured: the push authenticates with the token header, not a key",
        )
    })?;
    // Refuse an already git-backed package, naming the URL it
    // syncs from. A malformed scmsync record fails closed here
    // instead of reading as "not git-backed".
    let meta = client.package_meta(project, package)?;
    if let Some((url, _)) =
        client.package_scmsync_with_obsinfo(meta.scmsync.clone(), project, package)?
    {
        return Err(git_backed_refusal(
            project,
            package,
            "is already git-backed",
            &url,
        ));
    }
    // The repo pre-check: with an org the org owns the new repo,
    // else the token owner does. A repo of this name under that
    // owner already existing is a refusal naming it, not a 422
    // from the create. Only a NotFound proceeds — any other read
    // failure fails closed.
    let owner = match org {
        Some(org) => org.to_string(),
        None => gitea.current_user_login()?,
    };
    match gitea.repo_get(&owner, &repo) {
        Ok(_) => {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "Gitea repository {owner}/{repo} already exists; pass --repo to convert into another name"
                ),
            ));
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    // With an org, the pre-check runs before the source
    // download: the org exists, the caller is an org owner, and
    // every devel maintainer maps to a Gitea login. The
    // already-git-backed and repo-exists refusals above run
    // first, so a package with nothing to convert, or a target
    // repo that already exists, refuses before the org reads.
    let org_setup = match org {
        Some(org) => Some(convert_org_precheck(
            client, gitea, org, project, package, &repo, force,
        )?),
        None => None,
    };
    // Download the source before creating anything: a linked
    // package's source lives elsewhere, and an empty package has
    // nothing to push. The listing reads the authenticated route:
    // a hidden package 404s on the public one, while the meta
    // read above already proved the caller may see it.
    let listing = client.authed_directory_listing(project, package, &[])?;
    if listing.link_present || listing.entries.iter().any(|file| file.name == "_link") {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "package {project}/{package} is linked; its source lives in another package and cannot be converted"
            ),
        ));
    }
    let files: Vec<&SourceFile> = listing
        .entries
        .iter()
        .filter(|file| file.name != "_scmsync.obsinfo")
        .collect();
    if files.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("package {project}/{package} has no source files to convert"),
        ));
    }
    // The names are server data: refuse a backslash (a path
    // separator on Windows) and case-insensitive collisions
    // before any name is joined into the workdir — the checkout
    // applies the same check before it downloads.
    let names: Vec<&str> = files.iter().map(|file| file.name.as_str()).collect();
    check_file_names(&names)?;
    let workdir = crate::env::scratch_dir_with_prefix("geectl-convert-").map_err(|e| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!("failed to create the conversion work directory: {e}"),
        )
    })?;
    let root = workdir.path();
    // The downloads are pinned to the listing's srcmd5 and each
    // file is md5-verified, like the checkout: a revision landing
    // between the listing and a download must not mix revisions
    // into the pushed snapshot. A listing without a srcmd5 fails
    // closed instead of downloading unpinned. The downloads read
    // the authenticated route, like the listing: a hidden package
    // 404s on the public one. The expand variant is a no-op here
    // — linked packages were refused above, so for a non-linked
    // package it downloads the package's own files.
    let pin = match listing.srcmd5.as_deref() {
        Some(srcmd5) => RevisionSpec::parse(srcmd5).map_err(|_| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the directory listing of {project}/{package} carries an invalid srcmd5: {srcmd5:?}"
                ),
            )
        })?,
        None => {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "the directory listing of {project}/{package} carries no srcmd5: cannot pin the conversion downloads to one revision"
                ),
            ));
        }
    };
    for file in &files {
        let dest = root.join(&file.name);
        download_verified(
            client,
            project,
            package,
            &file.name,
            Some(&pin),
            &dest,
            file.md5.as_deref(),
            file.size,
            true,
        )?;
    }
    // Create the repo: the create verifies the response (privacy
    // and default branch) like repo-create does.
    let created = gitea
        .repo_create(
            &repo,
            &RepoCreateOptions {
                private,
                description: Some(description.clone()),
                default_branch: Some(branch.to_string()),
                org: org.map(str::to_string),
            },
            dry_run,
        )?
        .ok_or_else(|| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("Gitea repository {repo} was not created"),
            )
        })?;
    let clone_url = created.clone_url.clone();
    // The team setup runs after the repo is created and before
    // the push: a failure here leaves an empty orphaned repo,
    // which the error names with the team, so the operator knows
    // what to delete. The maintainer mapping is already proven
    // by the pre-check, so the remaining failures here are
    // server errors, not unmapped maintainers.
    let org_team = match (&org, &org_setup) {
        (Some(org), Some(setup)) => {
            // The setup error names the repo, the team, and the
            // exact cleanup; it propagates as written.
            let (_, team_created, members) =
                convert_org_team_setup(gitea, org, &repo, setup, force, dry_run)?;
            Some((setup.team.clone(), members, team_created))
        }
        _ => None,
    };
    // Everything after the repo creation is one fallible unit:
    // a failure names the created repo (and the team, when one
    // was set up), so the operator knows what to delete (or
    // re-run with --repo).
    let (head, scmsync_url, lag_secs) = convert_to_gitea_push_and_wire(
        client,
        gitea,
        project,
        package,
        &branch,
        &clone_url,
        scmsync_base.as_deref(),
        token,
        root,
        force,
        dry_run,
    )
    .map_err(|err| convert_push_wire_wrap_error(err, &org_team, &created.full_name))?;
    let team = org_team
        .as_ref()
        .map(|(team, members, _)| (team.as_str(), members.as_slice()));
    Ok(convert_to_gitea_result(
        project,
        package,
        &created.full_name,
        &branch,
        Some(&head),
        Some(&scmsync_url),
        Some(lag_secs),
        team,
        false,
        None,
    ))
}

/// The `convert-to-gitea` result line: the converted package, the
/// repo and branch, the pushed head, and the sync lag. In
/// dry-run the outcome fields are null and the line names the
/// planned repo, branch, and team.
#[allow(clippy::too_many_arguments)]
fn convert_to_gitea_result(
    project: &str,
    package: &str,
    repo: &str,
    branch: &str,
    head: Option<&str>,
    scmsync_url: Option<&str>,
    sync_lag_secs: Option<f64>,
    team: Option<(&str, &[String])>,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> CommandOutput {
    let payload = json!({
        "project": project,
        "package": package,
        "git_backed": !dry_run,
        "repo": repo,
        "branch": branch,
        "head": head,
        "scmsync_url": scmsync_url,
        "sync_lag_secs": sync_lag_secs,
        "team": team.map(|(name, _)| name),
        "members": team.map(|(_, members)| members).unwrap_or(&[]),
    });
    let result_line = if dry_run {
        let team_line = match team {
            Some((name, _)) => format!(", team {name}"),
            None => String::new(),
        };
        format!(
            "dry-run: would convert package {package} in project {project} to git-backed {repo} (branch {branch}){team_line}"
        )
    } else {
        let head = head.unwrap_or("?");
        let lag = sync_lag_secs
            .map(|lag| format!(", synced in {lag:.1}s"))
            .unwrap_or_default();
        let team_line = match team {
            Some((name, members)) => format!(", team {name} (members {})", members.join(", ")),
            None => String::new(),
        };
        format!(
            "converted package {package} in project {project} to git-backed {repo}#{branch} (head {head:.12}{lag}){team_line}"
        )
    };
    mutation_result(
        payload,
        format!("project: {project} package: {package}"),
        result_line,
        dry_run,
        plan,
    )
}

/// The `package-scmsync` answer: whether the package is
/// git-backed, the scmsync URL when it is, and the repo and branch
/// the URL tracks. `tracking_branch` is the obsinfo body's
/// `trackingbranch:` line, when the URL came from the fallback:
/// the composed `{url}#{revision}` URL never carries it, and a
/// revision pinning a commit names no branch. A scmsync URL that
/// does not parse is a server error — a malformed record must fail
/// closed, never read as "not git-backed".
fn package_scmsync_payload(
    project: &str,
    package: &str,
    scmsync: Option<&str>,
    tracking_branch: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    let Some(url) = scmsync else {
        let payload = json!({
            "project": project,
            "package": package,
            "git_backed": false,
            "scmsync_url": Value::Null,
            "repo": Value::Null,
            "branch": Value::Null,
        });
        let text = format!("project: {project} package: {package}\ngit_backed: false");
        return Ok(CommandOutput::new(payload, text));
    };
    // The stored scmsync is server content displayed by design, but
    // a credential in it must never reach the payload, the text, or
    // the error: the report names the sanitized URL, while the repo
    // and branch still resolve from the stored value.
    let display = crate::url::sanitize_url_for_error(url);
    let parsed = parse_scmsync_url(url).map_err(|_| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "{project}/{package} carries a scmsync URL that does not parse: {display:?}; refusing to treat it as not git-backed"
            ),
        )
    })?;
    let repo = format!("{}/{}", parsed.owner, parsed.repo);
    // The tracked branch: the fragment when it names a branch, the
    // tracking branch when the fragment pins a commit — the URL's
    // own `trackingbranch` query value first, else the obsinfo
    // body's `trackingbranch:` line, which the fallback path's
    // composed URL never carries. With neither, the package tracks
    // the repo's default branch, which this read does not resolve.
    // The duality is `ScmsyncRef`: the obsinfo fallback applies only to a pin, never to an unnamed URL.
    let branch = match scmsync_ref(&parsed) {
        ScmsyncRef::Branch(fragment) => Some(fragment),
        ScmsyncRef::ShaPin { tracking } => tracking.or_else(|| tracking_branch.map(str::to_string)),
        ScmsyncRef::Unnamed => None,
    };
    let payload = json!({
        "project": project,
        "package": package,
        "git_backed": true,
        "scmsync_url": display,
        "repo": repo,
        "branch": branch,
    });
    let mut text = format!(
        "project: {project} package: {package}\ngit_backed: true\nscmsync_url: {display}\nrepo: {repo}"
    );
    if let Some(branch) = &branch {
        text.push_str(&format!("\nbranch: {branch}"));
    }
    Ok(CommandOutput::new(payload, text))
}

fn render_package_matches(term: &str, matches: &[PackageMatch]) -> Result<String, GeectlError> {
    if matches.is_empty() {
        return Ok(format!("no packages matching '{term}'"));
    }
    // Descriptions are long free text and stay JSON-only; titles are
    // short identifiers and stay in the table.
    let rows: Vec<Vec<String>> = matches
        .iter()
        .map(|match_| {
            vec![
                match_.name.clone(),
                match_.project.clone(),
                match_
                    .title
                    .as_deref()
                    .map(strip_terminal_controls_marked)
                    .unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    render_table(&["NAME", "PROJECT", "TITLE"], &rows)
}

fn render_project_matches(term: &str, matches: &[ProjectMatch]) -> Result<String, GeectlError> {
    if matches.is_empty() {
        return Ok(format!("no projects matching '{term}'"));
    }
    let rows: Vec<Vec<String>> = matches
        .iter()
        .map(|match_| {
            vec![
                match_.name.clone(),
                match_
                    .title
                    .as_deref()
                    .map(strip_terminal_controls_marked)
                    .unwrap_or_else(|| "-".to_string()),
            ]
        })
        .collect();
    render_table(&["NAME", "TITLE"], &rows)
}

/// Render an scmsync project list: the id search carries no title,
/// so the table is names only. A page shorter than the server's
/// total names the shortfall, so a caller paging with
/// `--limit`/`--offset` can see there is more.
fn render_scmsync_projects(term: &str, list: &ScmsyncProjectList) -> Result<String, GeectlError> {
    if list.projects.is_empty() {
        if list.matches > 0 {
            return Ok(format!(
                "no projects on this page for '{term}' ({} matches in total; use --limit/--offset to page)",
                list.matches
            ));
        }
        return Ok(format!("no projects matching '{term}'"));
    }
    let rows: Vec<Vec<String>> = list
        .projects
        .iter()
        .map(|name| vec![name.clone()])
        .collect();
    let mut text = render_table(&["NAME"], &rows)?;
    if list.truncated() {
        text.push_str(&format!(
            "\nshowing {} of {} matches (use --limit/--offset to page)",
            list.projects.len(),
            list.matches
        ));
    }
    Ok(text)
}

/// Render staging projects: one section per project, with the state
/// on the name line and the staged, untracked, and obsolete request
/// lists as tables. A list the read did not ask for is absent, never
/// an empty table; an asked-for list with no requests reads `none`.
fn render_staging_projects(projects: &[StagingProject]) -> Result<String, GeectlError> {
    if projects.is_empty() {
        return Ok("no staging projects".to_string());
    }
    let mut sections: Vec<String> = Vec::new();
    for project in projects {
        let mut lines = vec![match &project.state {
            Some(state) => format!("name: {} state: {}", project.name, state),
            None => format!("name: {}", project.name),
        }];
        render_staged_requests(&mut lines, "staged", &project.staged_requests)?;
        render_staged_requests(&mut lines, "untracked", &project.untracked_requests)?;
        render_staged_requests(&mut lines, "obsolete", &project.obsolete_requests)?;
        render_missing_reviews(&mut lines, &project.missing_reviews)?;
        render_building_repositories(&mut lines, &project.building_repositories)?;
        render_broken_packages(&mut lines, &project.broken_packages)?;
        render_staging_checks(&mut lines, "missing checks", &project.missing_checks)?;
        render_staging_checks(&mut lines, "checks", &project.checks)?;
        sections.push(lines.join("\n"));
    }
    Ok(sections.join("\n"))
}

fn render_staged_requests(
    lines: &mut Vec<String>,
    label: &str,
    requests: &Option<Vec<StagedRequest>>,
) -> Result<(), GeectlError> {
    match requests {
        None => {}
        Some(requests) if requests.is_empty() => {
            lines.push(format!("{label}: none"));
        }
        Some(requests) => {
            lines.push(format!("{label}:"));
            let rows: Vec<Vec<String>> = requests
                .iter()
                .map(|request| {
                    vec![
                        request.id.to_string(),
                        request.request_type.clone(),
                        request.creator.clone(),
                        request.state.clone(),
                        request.package.clone().unwrap_or_else(|| "-".to_string()),
                    ]
                })
                .collect();
            lines.push(render_table(
                &["ID", "TYPE", "CREATOR", "STATE", "PACKAGE"],
                &rows,
            )?);
        }
    }
    Ok(())
}

fn render_missing_reviews(
    lines: &mut Vec<String>,
    reviews: &Option<Vec<MissingReview>>,
) -> Result<(), GeectlError> {
    match reviews {
        None => {}
        Some(reviews) if reviews.is_empty() => lines.push("missing reviews: none".to_string()),
        Some(reviews) => {
            lines.push("missing reviews:".to_string());
            let rows: Vec<Vec<String>> = reviews
                .iter()
                .map(|review| {
                    let reviewer = review
                        .by_group
                        .as_ref()
                        .map(|group| format!("group:{group}"))
                        .or_else(|| review.by_user.clone())
                        .or_else(|| {
                            review
                                .by_package
                                .as_ref()
                                .map(|package| format!("package:{package}"))
                        })
                        .or_else(|| {
                            review
                                .by_project
                                .as_ref()
                                .map(|project| format!("project:{project}"))
                        })
                        .unwrap_or_else(|| "-".to_string());
                    vec![
                        review.package.clone(),
                        review
                            .request
                            .map(|request| request.to_string())
                            .unwrap_or_else(|| "-".to_string()),
                        review.state.clone().unwrap_or_else(|| "-".to_string()),
                        review.creator.clone().unwrap_or_else(|| "-".to_string()),
                        reviewer,
                    ]
                })
                .collect();
            lines.push(render_table(
                &["PACKAGE", "REQUEST", "STATE", "CREATOR", "REVIEWER"],
                &rows,
            )?);
        }
    }
    Ok(())
}

fn render_building_repositories(
    lines: &mut Vec<String>,
    repos: &Option<Vec<BuildingRepository>>,
) -> Result<(), GeectlError> {
    match repos {
        None => {}
        Some(repos) if repos.is_empty() => {
            lines.push("building repositories: none".to_string());
        }
        Some(repos) => {
            lines.push("building repositories:".to_string());
            let rows: Vec<Vec<String>> = repos
                .iter()
                .map(|repo| {
                    vec![
                        repo.repository.clone(),
                        repo.arch.clone(),
                        repo.state.clone(),
                        repo.code.clone().unwrap_or_else(|| "-".to_string()),
                        repo.final_count
                            .map(|count| count.to_string())
                            .unwrap_or_else(|| "-".to_string()),
                        repo.tobuild_count
                            .map(|count| count.to_string())
                            .unwrap_or_else(|| "-".to_string()),
                    ]
                })
                .collect();
            lines.push(render_table(
                &["REPOSITORY", "ARCH", "STATE", "CODE", "FINAL", "TO_BUILD"],
                &rows,
            )?);
        }
    }
    Ok(())
}

fn render_broken_packages(
    lines: &mut Vec<String>,
    packages: &Option<Vec<BrokenPackage>>,
) -> Result<(), GeectlError> {
    match packages {
        None => {}
        Some(packages) if packages.is_empty() => {
            lines.push("broken packages: none".to_string());
        }
        Some(packages) => {
            lines.push("broken packages:".to_string());
            let rows: Vec<Vec<String>> = packages
                .iter()
                .map(|package| {
                    vec![
                        package.project.clone().unwrap_or_else(|| "-".to_string()),
                        package.package.clone(),
                        package.repository.clone(),
                        package.arch.clone().unwrap_or_else(|| "-".to_string()),
                        package.state.clone(),
                    ]
                })
                .collect();
            lines.push(render_table(
                &["PROJECT", "PACKAGE", "REPOSITORY", "ARCH", "STATE"],
                &rows,
            )?);
        }
    }
    Ok(())
}

fn render_staging_checks(
    lines: &mut Vec<String>,
    label: &str,
    checks: &Option<Vec<StagingCheck>>,
) -> Result<(), GeectlError> {
    match checks {
        None => {}
        Some(checks) if checks.is_empty() => lines.push(format!("{label}: none")),
        Some(checks) => {
            lines.push(format!("{label}:"));
            let rows: Vec<Vec<String>> = checks
                .iter()
                .map(|check| {
                    vec![
                        check.name.clone(),
                        check.state.clone().unwrap_or_else(|| "-".to_string()),
                        check
                            .required
                            .map(|required| required.to_string())
                            .unwrap_or_else(|| "-".to_string()),
                        check
                            .short_description
                            .clone()
                            .unwrap_or_else(|| "-".to_string()),
                        check.url.clone().unwrap_or_else(|| "-".to_string()),
                    ]
                })
                .collect();
            lines.push(render_table(
                &["NAME", "STATE", "REQUIRED", "DESCRIPTION", "URL"],
                &rows,
            )?);
        }
    }
    Ok(())
}

fn render_owners(owners: &[Owner], verbose: bool) -> String {
    if owners.is_empty() {
        return "no owners".to_string();
    }
    let lines: Vec<String> = owners
        .iter()
        .map(|owner| {
            let persons = if owner.persons.is_empty() {
                "-".to_string()
            } else {
                // Verbose persons render as `login (realname
                // <email>)`; groups keep the role form either way.
                let render_person = if verbose {
                    render_named_role_verbose
                } else {
                    render_named_role
                };
                owner
                    .persons
                    .iter()
                    .map(render_person)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let groups = if owner.groups.is_empty() {
                "-".to_string()
            } else {
                owner
                    .groups
                    .iter()
                    .map(render_named_role)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            // An empty root project (the real Container response
            // carries rootproject="") drops out of the head instead
            // of leaving a leading space.
            let head = [
                owner.root_project.as_str(),
                owner.project.as_str(),
                owner.package.as_deref().unwrap_or("-"),
            ]
            .iter()
            .filter(|segment| !segment.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
            format!("{head}: persons: {persons}; groups: {groups}")
        })
        .collect();
    lines.join("\n")
}

/// A role as `name (role)`, with ` <email>` when the role carries
/// one (owner searches fill the email in from `whois()`; meta roles
/// carry none).
fn render_named_role(role: &NamedRole) -> String {
    // The name and email are stripped here, leaving a marker where
    // characters were removed, not at the meta parse: meta roles
    // round-trip to the server (a role grant writes the parsed role
    // list back), so stripping at the parse would silently rewrite
    // the stored name. Owner-search roles are stripped at their
    // parse too; this is the defense in depth.
    let name = strip_terminal_controls_marked(&role.name);
    match &role.email {
        Some(email) => format!(
            "{} ({}) <{}>",
            name,
            role.role,
            strip_terminal_controls_marked(email)
        ),
        None => format!("{} ({})", name, role.role),
    }
}

/// A person as `login (realname <email>)` for `--verbose`: the role
/// drops out, and a person with no realname renders without it
/// (`login (<email>)`), never a blank. Without an email there is
/// nothing verbose to show, so the role form stands.
fn render_named_role_verbose(role: &NamedRole) -> String {
    // The name, real name, and email are stripped at the render,
    // leaving a marker where characters were removed — like the
    // role form, the parse keeps them verbatim.
    let name = strip_terminal_controls_marked(&role.name);
    match (&role.realname, &role.email) {
        (Some(realname), Some(email)) => {
            format!(
                "{} ({} <{}>)",
                name,
                strip_terminal_controls_marked(realname),
                strip_terminal_controls_marked(email)
            )
        }
        (None, Some(email)) => format!("{} (<{}>)", name, strip_terminal_controls_marked(email)),
        (_, None) => render_named_role(role),
    }
}

fn render_person(person: &Person) -> String {
    let mut lines = vec![format!("login: {}", person.login)];
    if let Some(email) = &person.email {
        lines.push(format!("email: {}", strip_terminal_controls_marked(email)));
    }
    if let Some(realname) = &person.realname {
        lines.push(format!(
            "realname: {}",
            strip_terminal_controls_marked(realname)
        ));
    }
    lines.push(format!("state: {}", person.state));
    lines.join("\n")
}

fn render_project_diff(packages: &[PackageDiff]) -> Result<String, GeectlError> {
    if packages.is_empty() {
        return Ok("no packages".to_string());
    }
    let rows: Vec<Vec<String>> = packages
        .iter()
        .map(|package| {
            vec![
                package.name.clone(),
                package_diff_status(package.status).to_string(),
            ]
        })
        .collect();
    let mut text = render_table(&["NAME", "STATUS"], &rows)?;
    for package in packages {
        if package.status != PackageDiffStatus::Differs {
            continue;
        }
        text.push_str(&format!("\npackage {}:", package.name));
        if !package.files.is_empty() {
            // The per-file sections come from the binary-aware
            // helper: a binary file carries a note with its md5
            // and size instead of an (empty) diff.
            text.push_str(&format!("\n{}", render_file_patch_sections(&package.files)));
        }
        if !package.requests.is_empty() {
            text.push_str(&format!("\nrequests: {}", package.requests.join(", ")));
        }
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{GITEA_TOKEN_FILE_VAR, GITEA_TOKEN_VAR};
    use crate::changelog::spec::extract_spec_version;
    use crate::cli::{Cli, Command};
    use crate::obs::BuildFlag;
    use crate::obs::DevelSource;
    use crate::obs::DirectoryListing;
    use crate::obs::test_support::{
        FakeHttp, RestoreVar, TestTempDir, basic_credentials, run_test_in_subprocess,
    };
    use clap::Parser;

    fn parse(args: &[&str]) -> RemoteCommand {
        match Cli::parse_from(args).command {
            Some(Command::Remote { command }) => command,
            _ => panic!("expected a remote command, got {:?}", args),
        }
    }

    #[test]
    fn render_table_flattens_a_cell_to_one_line() {
        // A cell carrying a newline, a tab, and U+2028/29
        // renders as one line: the row layout holds, and the
        // width measures the flattened cell.
        let text = render_table(
            &["ID", "STATE"],
            &[vec![
                "a\u{2028}b\nc\td\u{2029}e".to_string(),
                "x".to_string(),
            ]],
        )
        .expect("table renders");
        assert_eq!(text, "ID        STATE\na b c d e x");
    }

    #[test]
    fn cat_parses_positionals_and_optional_rev() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "cat",
            "openSUSE:Factory",
            "vim",
            "vim.spec",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::Cat {
                project,
                package,
                file,
                rev: None,
            } if project == "openSUSE:Factory" && package == "vim" && file == "vim.spec"
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "cat",
            "openSUSE:Factory",
            "vim",
            "vim.spec",
            "--rev",
            "12",
        ]);
        assert!(matches!(parsed, RemoteCommand::Cat { rev: Some(ref r), .. } if r == "12"));
        let parsed = parse(&[
            "geectl",
            "remote",
            "cat",
            "openSUSE:Factory",
            "vim",
            "vim.spec",
            "--rev",
            "0123456789abcdef0123456789abcdef",
        ]);
        assert!(
            matches!(parsed, RemoteCommand::Cat { rev: Some(ref r), .. } if r == "0123456789abcdef0123456789abcdef")
        );
    }

    #[test]
    fn list_files_parses_optional_rev() {
        let parsed = parse(&["geectl", "remote", "list-files", "P", "K"]);
        assert!(matches!(
            parsed,
            RemoteCommand::ListFiles {
                project,
                package,
                rev: None,
                include_deleted: false,
                expand: false,
            } if project == "P" && package == "K"
        ));
        let parsed = parse(&["geectl", "remote", "list-files", "P", "K", "--rev", "12"]);
        assert!(matches!(parsed, RemoteCommand::ListFiles { rev: Some(ref r), .. } if r == "12"));
        let parsed = parse(&[
            "geectl",
            "remote",
            "list-files",
            "P",
            "K",
            "--rev",
            "0123456789abcdef0123456789abcdef",
        ]);
        assert!(
            matches!(parsed, RemoteCommand::ListFiles { rev: Some(ref r), .. } if r == "0123456789abcdef0123456789abcdef")
        );
    }

    #[test]
    fn devel_project_parses_optional_target_project() {
        let parsed = parse(&["geectl", "remote", "devel-project", "vim"]);
        assert!(matches!(
            parsed,
            RemoteCommand::DevelProject {
                target_project: None,
                ..
            }
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "devel-project",
            "vim",
            "--target-project",
            "test:factory",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::DevelProject {
                target_project: Some(ref target),
                ..
            } if target == "test:factory"
        ));
    }

    #[test]
    fn sle_membership_parses_project_and_package() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "sle-membership",
            "openSUSE:Leap:16.0",
            "vim",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::SleMembership { ref project, ref package }
                if project == "openSUSE:Leap:16.0" && package == "vim"
        ));
    }

    #[test]
    fn versions_parses_package() {
        let parsed = parse(&["geectl", "remote", "versions", "vim"]);
        assert!(matches!(
            parsed,
            RemoteCommand::Versions { package } if package == "vim"
        ));
    }

    #[test]
    fn published_version_parses_coordinates_and_arch() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "published-version",
            "openSUSE:Tumbleweed",
            "standard",
            "bash",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::PublishedVersion {
                ref project,
                ref repository,
                ref package,
                arch: None,
            } if project == "openSUSE:Tumbleweed" && repository == "standard" && package == "bash"
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "published-version",
            "openSUSE:Tumbleweed",
            "standard",
            "bash",
            "--arch",
            "aarch64",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::PublishedVersion {
                arch: Some(ref arch),
                ..
            } if arch == "aarch64"
        ));
    }

    #[test]
    fn list_files_parses_include_deleted() {
        let parsed = parse(&["geectl", "remote", "list-files", "P", "K"]);
        assert!(matches!(
            parsed,
            RemoteCommand::ListFiles {
                include_deleted: false,
                ..
            }
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "list-files",
            "P",
            "K",
            "--include-deleted",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::ListFiles {
                include_deleted: true,
                ..
            }
        ));
    }

    #[test]
    fn list_files_parses_expand() {
        let parsed = parse(&["geectl", "remote", "list-files", "P", "K", "--expand"]);
        assert!(matches!(
            parsed,
            RemoteCommand::ListFiles { expand: true, .. }
        ));
    }

    #[test]
    fn list_files_expand_conflicts_with_include_deleted() {
        for args in [
            vec![
                "geectl",
                "remote",
                "list-files",
                "P",
                "K",
                "--expand",
                "--include-deleted",
            ],
            vec![
                "geectl",
                "remote",
                "list-files",
                "P",
                "K",
                "--include-deleted",
                "--expand",
            ],
        ] {
            let err = Cli::try_parse_from(&args).unwrap_err();
            assert_eq!(
                err.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "{args:?}"
            );
        }
    }

    // The CLI parse in an unoptimized build needs ~1.5 MiB of stack
    // (the production binary runs on a 32 MiB thread for the same
    // reason, see main); the Windows test thread carries 2 MiB, and
    // this test's deepest parse paths exceed it once another global
    // flag is added. Run the body on a thread with an explicit stack
    // instead; a panic resumes on the test thread so the failure
    // still reports at its own site.
    #[test]
    fn list_commands_parse_positionals() {
        let child = crate::env::spawn_with_builder(
            std::thread::Builder::new().stack_size(8 * 1024 * 1024),
            list_commands_parse_positionals_inner,
        )
        .unwrap();
        match child.join() {
            Ok(()) => (),
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    fn list_commands_parse_positionals_inner() {
        assert!(matches!(
            parse(&["geectl", "remote", "list-files", "P", "K"]),
            RemoteCommand::ListFiles { .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "list-packages", "P"]),
            RemoteCommand::ListPackages { .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "devel-packages", "P"]),
            RemoteCommand::DevelPackages { .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "package-log", "P", "K"]),
            RemoteCommand::PackageLog { range: None, .. }
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "package-log",
            "P",
            "K",
            "--range",
            "1:3",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::PackageLog {
                range: Some(range),
                ..
            } if range == "1:3"
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "package-log",
            "P",
            "K",
            "--range",
            "1:3",
            "--limit",
            "2",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::PackageLog {
                range: Some(range),
                limit: Some(2),
                ..
            } if range == "1:3"
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "revision-patch", "P", "K", "7"]),
            RemoteCommand::RevisionPatch { rev: 7, .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "project-meta", "P"]),
            RemoteCommand::ProjectMeta { .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "package-meta", "P", "K"]),
            RemoteCommand::PackageMeta { .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "package-scmsync", "P", "K"]),
            RemoteCommand::PackageScmsync { .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "search-packages", "vim"]),
            RemoteCommand::SearchPackages { exact: false, .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "search-packages", "vim", "--exact"]),
            RemoteCommand::SearchPackages { exact: true, .. }
        ));
        assert!(matches!(
            parse(&[
                "geectl",
                "remote",
                "search-packages",
                "--devel-project",
                "devel:languages:python"
            ]),
            RemoteCommand::SearchPackages {
                term: None,
                exact: false,
                devel_project: Some(_),
            }
        ));
        assert!(matches!(
            parse(&[
                "geectl",
                "remote",
                "search-packages",
                "vim",
                "--devel-project",
                "devel:languages:python"
            ]),
            RemoteCommand::SearchPackages {
                term: Some(_),
                exact: false,
                devel_project: Some(_),
            }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "search-projects", "openSUSE"]),
            RemoteCommand::SearchProjects { exact: false, .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "search-projects", "openSUSE", "--exact"]),
            RemoteCommand::SearchProjects { exact: true, .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "owners", "P", "K"]),
            RemoteCommand::Owners { .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "owners-for-binary", "vim"]),
            RemoteCommand::OwnersForBinary { .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "owners-for-package", "vim"]),
            RemoteCommand::OwnersForPackage { .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "owners", "P", "K", "--verbose"]),
            RemoteCommand::Owners { verbose: true, .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "owners-for-binary", "vim", "--verbose"]),
            RemoteCommand::OwnersForBinary { verbose: true, .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "owners-for-package", "vim", "--verbose"]),
            RemoteCommand::OwnersForPackage { verbose: true, .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "maintainers", "P", "K"]),
            RemoteCommand::Maintainers { .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "project-maintainers", "P"]),
            RemoteCommand::ProjectMaintainers { .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "maintainers-union", "P", "K"]),
            RemoteCommand::MaintainersUnion { .. }
        ));
        match parse(&["geectl", "remote", "whois", "alice"]) {
            RemoteCommand::Whois { login } => {
                assert_eq!(login.as_deref(), Some("alice"));
            }
            _ => panic!("wrong variant"),
        }
        match parse(&["geectl", "remote", "whois"]) {
            RemoteCommand::Whois { login } => assert_eq!(login, None),
            _ => panic!("wrong variant"),
        }
        match parse(&["geectl", "remote", "whoami", "alice"]) {
            RemoteCommand::Whois { login } => {
                assert_eq!(login.as_deref(), Some("alice"));
            }
            _ => panic!("wrong variant"),
        }
        match parse(&["geectl", "remote", "whoami"]) {
            RemoteCommand::Whois { login } => assert_eq!(login, None),
            _ => panic!("wrong variant"),
        }
        match parse(&["geectl", "remote", "group-members", "reviewers"]) {
            RemoteCommand::GroupMembers { group } => assert_eq!(group, "reviewers"),
            _ => panic!("wrong variant"),
        }
        match parse(&[
            "geectl",
            "remote",
            "notifications",
            "--kind",
            "comments",
            "--read",
        ]) {
            RemoteCommand::Notifications {
                kind,
                read,
                project,
                group,
            } => {
                assert_eq!(kind.as_deref(), Some("comments"));
                assert!(read);
                assert_eq!(project, None);
                assert_eq!(group, None);
            }
            _ => panic!("wrong variant"),
        }
        assert!(matches!(
            parse(&["geectl", "remote", "link-target", "P", "K"]),
            RemoteCommand::LinkTarget { .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "devel-project", "vim"]),
            RemoteCommand::DevelProject { .. }
        ));
    }

    #[test]
    fn expand_link_parses_optional_rev() {
        let parsed = parse(&["geectl", "remote", "expand-link", "P", "K"]);
        assert!(matches!(
            parsed,
            RemoteCommand::ExpandLink {
                project,
                package,
                rev: None,
            } if project == "P" && package == "K"
        ));
        let parsed = parse(&["geectl", "remote", "expand-link", "P", "K", "--rev", "12"]);
        assert!(matches!(parsed, RemoteCommand::ExpandLink { rev: Some(ref r), .. } if r == "12"));
    }

    #[test]
    fn resolve_whois_login_prefers_the_given_login() {
        let resolved = resolve_whois_login(
            &Some("alice".to_string()),
            &Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".into(),
            },
        )
        .unwrap();
        assert_eq!(resolved, "alice");
    }

    #[test]
    fn resolve_whois_login_defaults_to_the_authenticated_user() {
        let resolved = resolve_whois_login(
            &None,
            &Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".into(),
            },
        )
        .unwrap();
        assert_eq!(resolved, "bob");
    }

    #[test]
    fn group_members_result_renders_one_login_per_line() {
        let CommandOutput { payload, text, .. } =
            group_members_result("reviewers", &["alice".to_string(), "bob".to_string()]);
        assert_eq!(payload["group"], json!("reviewers"));
        assert_eq!(payload["members"], json!(["alice", "bob"]));
        assert_eq!(text, "group: reviewers\nalice\nbob");
    }

    #[test]
    fn group_members_result_strips_terminal_controls_from_logins() {
        // Logins are server strings: the JSON arm carries them
        // verbatim, while the text render strips escape sequences
        // and flattens every line separator so one login cannot inject a line.
        let CommandOutput { payload, text, .. } = group_members_result(
            "reviewers",
            &[
                "a\u{1b}[2Jlice\u{7}".to_string(),
                "b\u{202e}ob\nforged".to_string(),
                "c\td\u{2028}e\u{2029}f".to_string(),
            ],
        );
        assert_eq!(
            payload["members"],
            json!([
                "a\u{1b}[2Jlice\u{7}",
                "b\u{202e}ob\nforged",
                "c\td\u{2028}e\u{2029}f"
            ])
        );
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\u{202e}'), "text: {text}");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert_eq!(text, "group: reviewers\na…lice…\nb…ob forged\nc d e f");
    }

    #[test]
    fn notifications_result_renders_count_and_lines() {
        let notifications = vec![Notification {
            id: 42,
            title: "Request 7 commented by bob".to_string(),
            event_type: "comment_for_request".to_string(),
            comment: Some("please fix".to_string()),
            description: None,
            state: None,
            when: None,
            who: Some("bob".to_string()),
            request_number: Some(7),
        }];
        let CommandOutput { payload, text, .. } =
            notifications_result(None, false, None, None, &notifications);
        assert_eq!(payload["count"], 1);
        assert_eq!(payload["notifications"][0]["request_number"], 7);
        assert_eq!(
            text,
            "notifications state=unread count=1\n42 comment_for_request request 7 Request 7 commented by bob"
        );
        let CommandOutput { text, .. } = notifications_result(None, false, None, None, &[]);
        assert_eq!(text, "notifications state=unread count=0\nno notifications");
    }

    #[test]
    fn group_members_result_empty_is_no_members() {
        let CommandOutput { payload, text, .. } = group_members_result("reviewers", &[]);
        assert_eq!(payload["members"], json!([]));
        assert_eq!(text, "group: reviewers\nno members");
    }

    #[test]
    fn resolve_whois_login_bearer_without_a_login_names_the_login_override() {
        // A Bearer token authenticates but names no user: the missing
        // input is the login, not the credential, so the refusal is a
        // ConfigError naming the `[LOGIN]` override - not MissingCredentials.
        let err = resolve_whois_login(
            &None,
            &Credentials::Bearer {
                token: "api-key".into(),
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.to_string().contains("[LOGIN]"), "{err}");
        assert!(err.to_string().contains("GEECTL_OBS_USERNAME"), "{err}");
        assert!(
            err.to_string().contains("SSH outranks the API key"),
            "{err}"
        );
        assert!(
            err.to_string()
                .contains("unset the OBS API key first (GEECTL_OBS_APIKEY"),
            "{err}"
        );
        assert!(
            err.to_string().contains("GEECTL_OBS_PASSWORD_FILE"),
            "{err}"
        );
    }

    #[test]
    fn resolve_whois_login_fails_closed_without_any_credentials() {
        // No usable credential at all: the refusal is
        // MissingCredentials, distinct from a Bearer-token refusal.
        for credentials in [
            Credentials::None,
            Credentials::SshKey {
                path: std::path::PathBuf::from("/x"),
            },
        ] {
            let err = resolve_whois_login(&None, &credentials).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MissingCredentials);
            assert!(err.to_string().contains("GEECTL_OBS_APIKEY"), "{err}");
            assert!(
                err.to_string()
                    .contains("an SSH key takes precedence over an API key and a Basic pair, and a password beside an SSH key is refused"),
                "{err}"
            );
            assert!(
                err.to_string()
                    .contains("configure a username + SSH key (SSH Signature, preferred; for api.opensuse.org register the public key in SUSE ID at id.suse.com), or a username/password pair as a Basic fallback only"),
                "{err}"
            );
            assert!(
                err.to_string()
                    .contains("configure a Bearer token and pass the login"),
                "{err}"
            );
            assert!(
                err.to_string()
                    .contains("for the selected credential scope"),
                "{err}"
            );
        }
    }

    #[test]
    fn project_diff_parses_repeatable_filters_and_flag() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "project-diff",
            "OLD",
            "NEW",
            "--include",
            "vim",
            "--include",
            "curl",
            "--exclude",
            "kernel",
            "--annotate-requests",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::ProjectDiff {
                include,
                exclude,
                annotate_requests: true,
                ..
            } if include == vec!["vim", "curl"] && exclude == vec!["kernel"]
        ));
    }

    #[test]
    fn new_remote_commands_parse() {
        assert!(matches!(
            parse(&["geectl", "remote", "list-projects"]),
            RemoteCommand::ListProjects
        ));
        assert!(matches!(
            parse(&[
                "geectl",
                "remote",
                "diff-packages",
                "OLD",
                "vim",
                "NEW",
                "vim"
            ]),
            RemoteCommand::DiffPackages { .. }
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "repo-add",
            "P",
            "standard",
            "--arch",
            "x86_64",
            "--arch",
            "aarch64",
            "--path",
            "openSUSE:Factory/standard",
            "--disable-publish",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::RepoAdd {
                arch,
                path,
                disable_publish: true,
                ..
            } if arch == vec!["x86_64", "aarch64"]
                && path == vec!["openSUSE:Factory/standard"]
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "repo-remove", "P", "standard"]),
            RemoteCommand::RepoRemove { .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "repo-disable", "P", "K", "standard"]),
            RemoteCommand::RepoDisable { .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "repo-enable", "P", "K", "standard"]),
            RemoteCommand::RepoEnable { .. }
        ));
    }

    #[test]
    fn upload_file_parses_from_and_binary() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "upload-file",
            "P",
            "K",
            "vim.spec",
            "--from",
            "vim.spec",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::UploadFile {
                from,
                binary: false,
                ..
            } if from.as_os_str() == std::ffi::OsStr::new("vim.spec")
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "upload-file",
            "P",
            "K",
            "vim.spec",
            "--from",
            "vim.spec",
            "--binary",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::UploadFile { binary: true, .. }
        ));
        assert!(
            Cli::try_parse_from(["geectl", "remote", "upload-file", "P", "K", "vim.spec"]).is_err()
        );
    }

    #[test]
    fn upload_file_accepts_force() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "upload-file",
            "P",
            "K",
            "vim.spec",
            "--from",
            "vim.spec",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::UploadFile { force: false, .. }
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "upload-file",
            "P",
            "K",
            "vim.spec",
            "--from",
            "vim.spec",
            "--force",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::UploadFile { force: true, .. }
        ));
    }

    #[test]
    fn upload_file_result_carries_revision_in_both_formats() {
        let CommandOutput { payload, text, .. } = upload_file_result(
            "P",
            "K",
            "vim.spec",
            Some(7),
            DevelGuardBypass::Bypass,
            false,
            None,
        );
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["package"], "K");
        assert_eq!(payload["file"], "vim.spec");
        assert_eq!(payload["rev"], 7);
        assert_eq!(payload["bypass_devel_guard"], true);
        assert_eq!(payload["dry_run"], false);
        assert_eq!(
            text,
            "project: P package: K file: vim.spec\ndry_run: false\nuploaded file vim.spec to project P package K (revision 7) (bypass-devel-guard)"
        );
        let CommandOutput { payload, text, .. } = upload_file_result(
            "P",
            "K",
            "vim.spec",
            None,
            DevelGuardBypass::Enforce,
            true,
            Some(vec![
                "[dry-run] would: upload file P/K/vim.spec".to_string(),
            ]),
        );
        assert_eq!(payload["bypass_devel_guard"], false);
        assert_eq!(payload["rev"], Value::Null);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(
            payload["plan"][0],
            "[dry-run] would: upload file P/K/vim.spec"
        );
        assert_eq!(
            text,
            "project: P package: K file: vim.spec\ndry_run: true\ndry-run: would upload file vim.spec to project P package K\n[dry-run] would: upload file P/K/vim.spec"
        );
    }

    #[test]
    fn create_project_parses_title_and_description() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "create-project",
            "home:alice",
            "--title",
            "Alice",
            "--description",
            "Alice's project",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::CreateProject {
                title,
                description,
                ..
            } if title == "Alice" && description == "Alice's project"
        ));
        assert!(Cli::try_parse_from(["geectl", "remote", "create-project", "home:alice"]).is_err());
        assert!(
            Cli::try_parse_from([
                "geectl",
                "remote",
                "create-project",
                "home:alice",
                "--title",
                "Alice"
            ])
            .is_err()
        );
    }

    #[test]
    fn create_project_result_carries_title_in_both_formats() {
        let CommandOutput { payload, text, .. } = create_project_result(
            "home:alice",
            "Alice",
            "A very long description",
            false,
            None,
        );
        assert_eq!(payload["project"], "home:alice");
        assert_eq!(payload["title"], "Alice");
        assert_eq!(payload["description"], "A very long description");
        assert_eq!(payload["dry_run"], false);
        assert!(!text.contains("A very long description"));
        assert_eq!(
            text,
            "project: home:alice\ndry_run: false\ncreated project home:alice (title: Alice)"
        );
        let CommandOutput { payload, text, .. } = create_project_result(
            "home:alice",
            "Alice",
            "A very long description",
            true,
            Some(vec![
                "[dry-run] would: create project home:alice".to_string(),
            ]),
        );
        assert_eq!(payload["dry_run"], true);
        assert_eq!(
            payload["plan"][0],
            "[dry-run] would: create project home:alice"
        );
        assert_eq!(
            text,
            "project: home:alice\ndry_run: true\ndry-run: would create project home:alice (title: Alice)\n[dry-run] would: create project home:alice"
        );
    }

    #[test]
    fn create_group_parses_title_email_members_and_maintainers() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "create-group",
            "factory-maintainers",
            "--email",
            "factory-maintainers@example.com",
            "--member",
            "alice",
            "--member",
            "bob",
            "--maintainer",
            "alice",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::CreateGroup {
                title,
                email,
                members,
                maintainers,
            } if title == "factory-maintainers"
                && email.as_deref() == Some("factory-maintainers@example.com")
                && members == ["alice", "bob"]
                && maintainers == ["alice"]
        ));
        // The email and both lists are optional: a bare title
        // writes them empty.
        assert!(matches!(
            parse(&["geectl", "remote", "create-group", "reviewers"]),
            RemoteCommand::CreateGroup {
                email: None,
                members,
                maintainers,
                ..
            } if members.is_empty() && maintainers.is_empty()
        ));
    }

    #[test]
    fn create_group_result_carries_the_definition_in_both_formats() {
        let group = GroupDefinition {
            title: "factory-maintainers".to_string(),
            email: Some("factory-maintainers@example.com".to_string()),
            members: vec!["alice".to_string(), "bob".to_string()],
            maintainers: vec!["alice".to_string()],
        };
        let CommandOutput { payload, text, .. } = create_group_result(&group, false, None);
        assert_eq!(payload["title"], "factory-maintainers");
        assert_eq!(payload["email"], "factory-maintainers@example.com");
        assert_eq!(payload["members"], json!(["alice", "bob"]));
        assert_eq!(payload["maintainers"], json!(["alice"]));
        assert_eq!(payload["dry_run"], false);
        assert_eq!(
            text,
            "group: factory-maintainers\ndry_run: false\ncreated or updated group factory-maintainers (email: factory-maintainers@example.com; members: alice, bob; maintainers: alice)"
        );
        let bare = GroupDefinition {
            title: "reviewers".to_string(),
            ..GroupDefinition::default()
        };
        let CommandOutput { payload, text, .. } = create_group_result(
            &bare,
            true,
            Some(vec![
                "[dry-run] would: create or update group reviewers".to_string(),
            ]),
        );
        assert_eq!(payload["email"], Value::Null);
        assert_eq!(payload["members"], json!([]));
        assert_eq!(payload["dry_run"], true);
        assert_eq!(
            text,
            "group: reviewers\ndry_run: true\ndry-run: would create or update group reviewers (email: none; members: none; maintainers: none)\n[dry-run] would: create or update group reviewers"
        );
        // The text line is bounded like the plan; the payload
        // carries the complete list.
        let many = GroupDefinition {
            title: "reviewers".to_string(),
            members: (0..30).map(|n| format!("member{n:02}")).collect(),
            ..GroupDefinition::default()
        };
        let CommandOutput { payload, text, .. } = create_group_result(&many, false, None);
        assert_eq!(payload["members"].as_array().unwrap().len(), 30);
        assert!(text.contains("…"), "result must truncate: {text}");
        assert!(!text.contains("member29"), "result: {text}");
    }

    #[test]
    fn create_package_parses_title_description_and_options() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "create-package",
            "P",
            "K",
            "--title",
            "Vi",
            "--description",
            "Vi IMproved",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::CreatePackage {
                scmsync: None,
                force: false,
                ..
            }
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "create-package",
            "P",
            "K",
            "--title",
            "Vi",
            "--description",
            "Vi IMproved",
            "--scmsync",
            "https://example.com/vim#main",
            "--force",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::CreatePackage {
                scmsync: Some(scmsync),
                force: true,
                ..
            } if scmsync == "https://example.com/vim#main"
        ));
        assert!(Cli::try_parse_from(["geectl", "remote", "create-package", "P", "K"]).is_err());
    }

    #[test]
    fn create_token_parses_operation_and_scope_flags() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "create-token",
            "--operation",
            "rebuild",
            "--project",
            "test:factory",
            "--package",
            "test-pkgA",
            "--description",
            "nightly rebuild",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::CreateToken {
                operation: TokenOperation::Rebuild,
                project: Some(project),
                package: Some(package),
                description: Some(description),
                scm_token: None,
            } if project == "test:factory" && package == "test-pkgA" && description == "nightly rebuild"
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "create-token",
            "--operation",
            "runservice",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::CreateToken {
                operation: TokenOperation::Runservice,
                project: None,
                package: None,
                description: None,
                scm_token: None,
            }
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "create-token",
            "--operation",
            "workflow",
            "--scm-token",
            "ghp_scm_pat",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::CreateToken {
                operation: TokenOperation::Workflow,
                project: None,
                package: None,
                description: None,
                scm_token: Some(token),
            } if token == "ghp_scm_pat"
        ));
        assert!(
            Cli::try_parse_from(["geectl", "remote", "create-token", "--operation", "bogus"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["geectl", "remote", "create-token"]).is_err());
    }

    #[test]
    fn list_tokens_and_delete_token_parse() {
        let parsed = parse(&["geectl", "remote", "list-tokens"]);
        assert!(matches!(parsed, RemoteCommand::ListTokens));
        let parsed = parse(&["geectl", "remote", "delete-token", "42"]);
        assert!(matches!(parsed, RemoteCommand::DeleteToken { id: 42 }));
        assert!(Cli::try_parse_from(["geectl", "remote", "delete-token"]).is_err());
        assert!(Cli::try_parse_from(["geectl", "remote", "delete-token", "nope"]).is_err());
    }

    #[test]
    fn maintainer_leaves_parse_project_package_and_grantee() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "maintainer-add",
            "test:factory",
            "test-pkgA",
            "--person",
            "alice",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::MaintainerAdd {
                project,
                package: Some(package),
                person: Some(person),
                group: None,
                role,
                bypass_devel_guard: false,
            } if project == "test:factory"
                && package == "test-pkgA"
                && person == "alice"
                && role == "maintainer"
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "maintainer-delete",
            "test:factory",
            "--group",
            "editors",
            "--role",
            "reviewer",
            "--force",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::MaintainerDelete {
                package: None,
                person: None,
                group: Some(group),
                role,
                force: true,
                ..
            } if group == "editors" && role == "reviewer"
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "set-bugowner",
            "test:factory",
            "test-pkgA",
            "--person",
            "bob",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::SetBugowner {
                person: Some(person),
                group: None,
                force: false,
                ..
            } if person == "bob"
        ));
        // Exactly one grantee: neither and both are parse errors.
        assert!(
            Cli::try_parse_from(["geectl", "remote", "maintainer-add", "test:factory"]).is_err()
        );
        assert!(
            Cli::try_parse_from([
                "geectl",
                "remote",
                "maintainer-add",
                "test:factory",
                "--person",
                "alice",
                "--group",
                "editors",
            ])
            .is_err()
        );
    }

    #[test]
    fn maintainer_result_names_confirmations_and_no_ops() {
        let CommandOutput { payload, text, .. } = maintainer_result(
            "delete",
            "test:factory",
            Some("test-pkgA"),
            Some("alice"),
            None,
            "maintainer",
            Some(true),
            true,
            true,
            false,
            None,
        );
        assert_eq!(payload["changed"], true);
        assert!(
            text.contains(
                "removed maintainer role for person alice from package test:factory/test-pkgA (force, bypass-devel-guard)"
            ),
            "{text}"
        );

        let CommandOutput { payload, text, .. } = maintainer_result(
            "add",
            "test:factory",
            Some("test-pkgA"),
            None,
            Some("editors"),
            "reviewer",
            None,
            true,
            false,
            false,
            None,
        );
        assert_eq!(payload["changed"], false);
        assert!(
            text.contains(
                "reviewer role for group editors already present on package test:factory/test-pkgA (bypass-devel-guard)"
            ),
            "{text}"
        );

        let CommandOutput { payload, text, .. } = maintainer_result(
            "set-bugowner",
            "test:factory",
            None,
            Some("bob"),
            None,
            "bugowner",
            Some(false),
            false,
            false,
            false,
            None,
        );
        assert_eq!(payload["changed"], false);
        assert!(
            text.contains("bugowner for person bob already set on project test:factory"),
            "{text}"
        );

        let plan = Some(vec![
            "[dry-run] would skip: bugowner for person bob already set on project test:factory"
                .to_string(),
        ]);
        let CommandOutput { payload, text, .. } = maintainer_result(
            "set-bugowner",
            "test:factory",
            Some("test-pkgA"),
            Some("bob"),
            None,
            "bugowner",
            Some(true),
            true,
            false,
            true,
            plan,
        );
        assert_eq!(payload["changed"], false);
        assert!(
            text.contains(
                "dry-run: would skip: bugowner for person bob already set on project test:factory (force, bypass-devel-guard)"
            ),
            "{text}"
        );
    }

    #[test]
    fn create_package_result_carries_scmsync_in_both_formats() {
        let CommandOutput { payload, text, .. } = create_package_result(
            "P",
            "K",
            "Vi",
            "A very long description",
            &CreatePackageOptions {
                scmsync: Some("https://example.com/vim#main".to_string()),
                force: true,
            },
            false,
            None,
        );
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["package"], "K");
        assert_eq!(payload["title"], "Vi");
        assert_eq!(payload["description"], "A very long description");
        assert_eq!(payload["scmsync"], "https://example.com/vim#main");
        assert_eq!(payload["force"], true);
        assert_eq!(payload["dry_run"], false);
        assert!(!text.contains("A very long description"));
        assert!(!text.contains("force"));
        assert_eq!(
            text,
            "project: P package: K\ndry_run: false\ncreated package K in project P (title: Vi; scmsync: https://example.com/vim#main)"
        );
        let CommandOutput { payload, text, .. } = create_package_result(
            "P",
            "K",
            "Vi",
            "A very long description",
            &CreatePackageOptions::default(),
            true,
            Some(vec!["[dry-run] would: create package P/K".to_string()]),
        );
        assert_eq!(payload["scmsync"], Value::Null);
        assert_eq!(payload["force"], false);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(payload["plan"][0], "[dry-run] would: create package P/K");
        assert_eq!(
            text,
            "project: P package: K\ndry_run: true\ndry-run: would create package K in project P (title: Vi)\n[dry-run] would: create package P/K"
        );
    }

    #[test]
    fn create_package_result_sanitizes_a_credentialed_scmsync() {
        // OCR ffcc9f6 F1: the result echoed the raw `--scmsync`
        // value in the JSON payload and the text line, while the
        // dry-run plan line next to it already showed the sanitized
        // URL. Both formats name the sanitized URL now.
        let CommandOutput { payload, text, .. } = create_package_result(
            "P",
            "K",
            "Vi",
            "A very long description",
            &CreatePackageOptions {
                scmsync: Some("https://user:MARKER@github.com/openSUSE/foo#main".to_string()),
                force: false,
            },
            true,
            Some(vec![
                "[dry-run] would: create package P/K (scmsync https://github.com/openSUSE/foo#main)"
                    .to_string(),
            ]),
        );
        assert!(!payload.to_string().contains("MARKER"), "{payload}");
        assert_eq!(payload["scmsync"], "https://github.com/openSUSE/foo#main");
        assert_eq!(payload["dry_run"], true);
        assert!(!text.contains("MARKER"), "{text}");
        assert!(
            text.contains("scmsync: https://github.com/openSUSE/foo#main"),
            "{text}"
        );
        assert!(
            text.contains("scmsync https://github.com/openSUSE/foo#main"),
            "{text}"
        );
    }

    #[test]
    fn create_token_result_omits_scm_token_from_payload_and_text() {
        let created = CreatedToken {
            id: 9,
            token: "s3cr3t-token".into(),
            operation: TokenOperation::Workflow,
            project: None,
            package: None,
            description: None,
        };
        let options = CreateTokenOptions {
            operation: TokenOperation::Workflow,
            scm_token: Some("ghp_scm_pat".into()),
            ..CreateTokenOptions::default()
        };
        let CommandOutput { payload, text, .. } =
            create_token_result(&options, Some(&created), false, None);
        assert_eq!(payload.get("scm_token"), None);
        assert!(!text.contains("ghp_scm_pat"));
        assert_eq!(payload["operation"], "workflow");
    }

    fn scm_lookup(
        map: &std::collections::HashMap<String, String>,
    ) -> impl Fn(&str) -> Option<String> + '_ {
        move |name| map.get(name).cloned()
    }

    fn scm_reader(
        map: &std::collections::HashMap<std::path::PathBuf, String>,
    ) -> impl Fn(&std::path::Path) -> std::io::Result<String> + '_ {
        move |path| {
            map.get(path)
                .cloned()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such file"))
        }
    }

    #[test]
    fn effective_scm_token_flag_wins_over_env() {
        let map =
            std::collections::HashMap::from([(SCM_TOKEN_VAR.to_string(), "env-pat".to_string())]);
        let files = std::collections::HashMap::new();
        let token = effective_scm_token(
            Some("flag-pat".into()),
            &scm_lookup(&map),
            &scm_reader(&files),
        )
        .unwrap();
        assert_eq!(token.as_ref().map(|t| t.expose()), Some("flag-pat"));
    }

    #[test]
    fn effective_scm_token_env_var_supplies_it() {
        let map =
            std::collections::HashMap::from([(SCM_TOKEN_VAR.to_string(), "env-pat".to_string())]);
        let files = std::collections::HashMap::new();
        let token = effective_scm_token(None, &scm_lookup(&map), &scm_reader(&files)).unwrap();
        assert_eq!(token.as_ref().map(|t| t.expose()), Some("env-pat"));
    }

    #[test]
    fn effective_scm_token_file_var_supplies_it() {
        let map = std::collections::HashMap::from([(
            SCM_TOKEN_FILE_VAR.to_string(),
            "/run/secrets/scm-token".to_string(),
        )]);
        let files = std::collections::HashMap::from([(
            std::path::PathBuf::from("/run/secrets/scm-token"),
            "file-pat\n".to_string(),
        )]);
        let token = effective_scm_token(None, &scm_lookup(&map), &scm_reader(&files)).unwrap();
        assert_eq!(token.as_ref().map(|t| t.expose()), Some("file-pat"));
    }

    #[test]
    fn effective_scm_token_both_env_sources_is_config_error() {
        let map = std::collections::HashMap::from([
            (SCM_TOKEN_VAR.to_string(), "env-pat".to_string()),
            (
                SCM_TOKEN_FILE_VAR.to_string(),
                "/run/secrets/scm-token".to_string(),
            ),
        ]);
        let files = std::collections::HashMap::new();
        let err = effective_scm_token(None, &scm_lookup(&map), &scm_reader(&files)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
    }

    #[test]
    fn effective_scm_token_unconfigured_is_none() {
        let map = std::collections::HashMap::new();
        let files = std::collections::HashMap::new();
        let token = effective_scm_token(None, &scm_lookup(&map), &scm_reader(&files)).unwrap();
        assert_eq!(token, None);
    }

    #[test]
    fn create_token_result_carries_id_and_secret_in_both_formats() {
        let created = CreatedToken {
            id: 1,
            token: "s3cr3t-token".into(),
            operation: TokenOperation::Rebuild,
            project: Some("test:factory".to_string()),
            package: Some("test-pkgA".to_string()),
            description: Some("nightly rebuild".to_string()),
        };
        let options = CreateTokenOptions {
            operation: TokenOperation::Rebuild,
            project: Some("test:factory".to_string()),
            package: Some("test-pkgA".to_string()),
            description: Some("nightly rebuild".to_string()),
            scm_token: None,
        };
        let CommandOutput { payload, text, .. } =
            create_token_result(&options, Some(&created), false, None);
        assert_eq!(payload["operation"], "rebuild");
        assert_eq!(payload["project"], "test:factory");
        assert_eq!(payload["package"], "test-pkgA");
        assert_eq!(payload["description"], "nightly rebuild");
        assert_eq!(payload["id"], 1);
        assert_eq!(payload["token"], "s3cr3t-token");
        assert_eq!(payload["dry_run"], false);
        assert_eq!(
            text,
            "operation: rebuild project: test:factory package: test-pkgA\ndry_run: false\ncreated rebuild token 1 for package test-pkgA in project test:factory\ntoken: s3cr3t-token"
        );
        let CommandOutput { payload, text, .. } = create_token_result(
            &CreateTokenOptions {
                operation: TokenOperation::Runservice,
                ..CreateTokenOptions::default()
            },
            None,
            true,
            Some(vec!["[dry-run] would: create runservice token".to_string()]),
        );
        assert_eq!(payload["operation"], "runservice");
        assert_eq!(payload["project"], Value::Null);
        assert_eq!(payload["package"], Value::Null);
        assert_eq!(payload["description"], Value::Null);
        assert_eq!(payload["id"], Value::Null);
        assert_eq!(payload["token"], Value::Null);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(
            payload["plan"][0],
            "[dry-run] would: create runservice token"
        );
        assert_eq!(
            text,
            "operation: runservice\ndry_run: true\ndry-run: would create runservice token\n[dry-run] would: create runservice token"
        );
    }

    #[test]
    fn list_tokens_result_renders_table_or_empty_line() {
        let tokens = vec![
            TokenEntry {
                id: 12795,
                token: "ybtQ9GiEPCyhqQbjaXpYzjzX".into(),
                kind: "token".to_string(),
                description: None,
                enabled: true,
                triggered_at: None,
                project: None,
                package: None,
            },
            TokenEntry {
                id: 3,
                token: "s3cr3t".into(),
                kind: "runservice".to_string(),
                description: Some("nightly".to_string()),
                enabled: false,
                triggered_at: Some("2026-11-20T10:00:00Z".to_string()),
                project: Some("home:scarabeus_iv".to_string()),
                package: Some("geectl".to_string()),
            },
        ];
        let CommandOutput { payload, text, .. } =
            list_tokens_result(tokens).expect("table renders");
        assert_eq!(payload["tokens"].as_array().unwrap().len(), 2);
        assert_eq!(payload["tokens"][0]["id"], 12795);
        assert_eq!(payload["tokens"][0]["token"], "ybtQ9GiEPCyhqQbjaXpYzjzX");
        assert_eq!(payload["tokens"][1]["kind"], "runservice");
        assert!(text.contains("12795"));
        assert!(text.contains("ybtQ9GiEPCyhqQbjaXpYzjzX"));
        assert!(text.contains("nightly"));
        assert!(text.contains("home:scarabeus_iv"));
        let CommandOutput { payload, text, .. } =
            list_tokens_result(Vec::new()).expect("table renders");
        assert_eq!(payload["tokens"].as_array().unwrap().len(), 0);
        assert_eq!(text, "no tokens");
    }

    #[test]
    fn delete_token_result_states_the_deletion_in_both_formats() {
        let CommandOutput { payload, text, .. } = delete_token_result(42, false, None);
        assert_eq!(payload["id"], 42);
        assert_eq!(payload["dry_run"], false);
        assert_eq!(text, "token: 42\ndry_run: false\ndeleted token 42");
        let CommandOutput { payload, text, .. } = delete_token_result(
            42,
            true,
            Some(vec!["[dry-run] would: delete token 42".to_string()]),
        );
        assert_eq!(payload["id"], 42);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(payload["plan"][0], "[dry-run] would: delete token 42");
        assert_eq!(
            text,
            "token: 42\ndry_run: true\ndry-run: would delete token 42\n[dry-run] would: delete token 42"
        );
    }

    #[test]
    fn delete_package_parses_force() {
        let parsed = parse(&["geectl", "remote", "delete-package", "P", "K"]);
        assert!(matches!(
            parsed,
            RemoteCommand::DeletePackage {
                force: false,
                bypass_devel_guard: false,
                ..
            }
        ));
        // Server force and the guard bypass are separate flags:
        // --force alone leaves the bypass unset, and
        // --bypass-devel-guard alone leaves force unset.
        let parsed = parse(&["geectl", "remote", "delete-package", "P", "K", "--force"]);
        assert!(matches!(
            parsed,
            RemoteCommand::DeletePackage {
                force: true,
                bypass_devel_guard: false,
                ..
            }
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "delete-package",
            "P",
            "K",
            "--bypass-devel-guard",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::DeletePackage {
                force: false,
                bypass_devel_guard: true,
                ..
            }
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "delete-package",
            "P",
            "K",
            "--force",
            "--bypass-devel-guard",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::DeletePackage {
                force: true,
                bypass_devel_guard: true,
                ..
            }
        ));
    }

    #[test]
    fn delete_package_parses_message() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "delete-package",
            "P",
            "K",
            "--comment",
            "cleanup",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::DeletePackage {
                message: Some(message),
                ..
            } if message == "cleanup"
        ));
    }

    #[test]
    fn delete_link_parses_project_and_package() {
        let parsed = parse(&["geectl", "remote", "delete-link", "P", "K"]);
        assert!(matches!(
            parsed,
            RemoteCommand::DeleteLink {
                project,
                package,
                force
            } if project == "P" && package == "K" && !force
        ));
    }

    #[test]
    fn delete_link_parses_force() {
        let parsed = parse(&["geectl", "remote", "delete-link", "P", "K"]);
        assert!(matches!(
            parsed,
            RemoteCommand::DeleteLink { force: false, .. }
        ));
        let parsed = parse(&["geectl", "remote", "delete-link", "P", "K", "--force"]);
        assert!(matches!(
            parsed,
            RemoteCommand::DeleteLink { force: true, .. }
        ));
    }

    #[test]
    fn delete_link_result_carries_coordinates_in_both_formats() {
        let CommandOutput { payload, text, .. } = delete_link_result(
            "P",
            "K",
            DevelGuardBypass::Bypass,
            true,
            Some(vec!["[dry-run] would: delete link of P/K".to_string()]),
        );
        assert_eq!(payload["bypass_devel_guard"], true);
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["package"], "K");
        assert_eq!(payload["dry_run"], true);
        assert_eq!(payload["plan"][0], "[dry-run] would: delete link of P/K");
        assert_eq!(
            text,
            "project: P package: K\ndry_run: true\ndry-run: would delete link of package K from project P (bypass-devel-guard)\n[dry-run] would: delete link of P/K"
        );
        let CommandOutput { payload, text, .. } =
            delete_link_result("P", "K", DevelGuardBypass::Enforce, false, None);
        assert_eq!(payload["bypass_devel_guard"], false);
        assert_eq!(payload["dry_run"], false);
        assert_eq!(
            text,
            "project: P package: K\ndry_run: false\ndeleted link of package K from project P"
        );
    }

    #[test]
    fn delete_file_parses_project_package_and_file() {
        let parsed = parse(&["geectl", "remote", "delete-file", "P", "K", "foo.spec"]);
        assert!(matches!(
            parsed,
            RemoteCommand::DeleteFile {
                project,
                package,
                file,
                force: false,
                ..
            } if project == "P" && package == "K" && file == "foo.spec"
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "delete-file",
            "P",
            "K",
            "foo.spec",
            "--force",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::DeleteFile { force: true, .. }
        ));
    }

    #[test]
    fn delete_file_result_carries_coordinates_in_both_formats() {
        let CommandOutput { payload, text, .. } = delete_file_result(
            "P",
            "K",
            "foo.spec",
            DevelGuardBypass::Bypass,
            true,
            Some(vec![
                "[dry-run] would: delete file P/K/foo.spec".to_string(),
            ]),
        );
        assert_eq!(payload["bypass_devel_guard"], true);
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["package"], "K");
        assert_eq!(payload["file"], "foo.spec");
        assert_eq!(payload["dry_run"], true);
        assert_eq!(
            payload["plan"][0],
            "[dry-run] would: delete file P/K/foo.spec"
        );
        assert_eq!(
            text,
            "project: P package: K file: foo.spec\ndry_run: true\ndry-run: would delete file foo.spec from package K in project P (bypass-devel-guard)\n[dry-run] would: delete file P/K/foo.spec"
        );
        let CommandOutput { payload, text, .. } =
            delete_file_result("P", "K", "foo.spec", DevelGuardBypass::Enforce, false, None);
        assert_eq!(payload["bypass_devel_guard"], false);
        assert_eq!(payload["dry_run"], false);
        assert_eq!(
            text,
            "project: P package: K file: foo.spec\ndry_run: false\ndeleted file foo.spec from package K in project P"
        );
    }

    #[test]
    fn set_project_meta_parses_field_flags() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "set-project-meta",
            "home:alice",
            "--title",
            "Alice",
            "--url",
            "https://example.org",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::SetProjectMeta {
                project,
                title: Some(title),
                description: None,
                url: Some(url),
                scmsync: None,
                devel_project: None,
                kind: None,
                add_person,
                remove_person,
                from_file: None,
            } if project == "home:alice"
                && title == "Alice"
                && url == "https://example.org"
                && add_person.is_empty()
                && remove_person.is_empty()
        ));
    }

    #[test]
    fn set_project_meta_parses_kind_flag() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "set-project-meta",
            "home:alice",
            "--kind",
            "maintenance",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::SetProjectMeta {
                project,
                title: None,
                description: None,
                url: None,
                scmsync: None,
                devel_project: None,
                kind: Some(kind),
                add_person,
                remove_person,
                from_file: None,
            } if project == "home:alice"
                && kind == "maintenance"
                && add_person.is_empty()
                && remove_person.is_empty()
        ));
    }

    #[test]
    fn set_project_meta_parses_from_file() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "set-project-meta",
            "home:alice",
            "--from-file",
            "meta.xml",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::SetProjectMeta {
                project,
                from_file: Some(path),
                title: None,
                ..
            } if project == "home:alice" && path.as_path() == Path::new("meta.xml")
        ));
    }

    #[test]
    fn set_project_meta_from_file_conflicts_with_field_flags() {
        // The leaves are bimodal: `--from-file` and the field
        // options are mutually exclusive, so clap refuses the pair
        // as a usage error.
        let err = Cli::try_parse_from([
            "geectl",
            "remote",
            "set-project-meta",
            "home:alice",
            "--from-file",
            "meta.xml",
            "--title",
            "Alice",
        ])
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn set_project_meta_from_file_conflicts_with_person_flags() {
        let err = Cli::try_parse_from([
            "geectl",
            "remote",
            "set-project-meta",
            "home:alice",
            "--from-file",
            "meta.xml",
            "--add-person",
            "alice:maintainer",
        ])
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn set_package_meta_parses_field_flags() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "set-package-meta",
            "P",
            "K",
            "--releasename",
            "vim",
            "--devel-project",
            "devel:languages:vim",
            "--force",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::SetPackageMeta {
                project,
                package,
                releasename: Some(releasename),
                devel_project: Some(devel),
                force: true,
                ..
            } if project == "P" && package == "K" && releasename == "vim" && devel == "devel:languages:vim"
        ));
    }

    #[test]
    fn set_package_meta_parses_from_file() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "set-package-meta",
            "P",
            "K",
            "--from-file",
            "meta.xml",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::SetPackageMeta {
                project,
                package,
                from_file: Some(path),
                title: None,
                ..
            } if project == "P" && package == "K" && path.as_path() == Path::new("meta.xml")
        ));
    }

    #[test]
    fn set_package_meta_from_file_conflicts_with_field_flags() {
        // The leaves are bimodal: `--from-file` and the field
        // options are mutually exclusive, so clap refuses the pair
        // as a usage error.
        let err = Cli::try_parse_from([
            "geectl",
            "remote",
            "set-package-meta",
            "P",
            "K",
            "--from-file",
            "meta.xml",
            "--devel-package",
            "vim",
        ])
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }

    /// Helper run only as a subprocess by `set_package_meta_person_changes_refuse_a_devel_project_target_when_the_guard_is_on`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn set_package_meta_person_changes_refuse_a_devel_project_target_when_the_guard_is_on_subprocess_helper()
     {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:tools\" package=\"foo\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let flags = PackageMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel_project: None,
            devel_package: None,
            add_person: vec![RoleGrant::person("bob", "maintainer")],
            remove_person: vec!["alice".to_string()],
        };
        let removals = vec![("alice".to_string(), vec!["maintainer".to_string()])];
        let err = apply_package_person_changes(
            &client,
            "devel:tools",
            "foo",
            &removals,
            &flags,
            &DryRun::new(false),
            DevelGuardBypass::Enforce,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DevelProjectWrite);
        // The guard's Factory lookup is the only request: the
        // refusal runs before any person change, so nothing is
        // read or written past it.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                true
            )]
        );
        assert!(http.put_calls().is_empty());
    }
    #[test]
    fn set_package_meta_person_changes_refuse_a_devel_project_target_when_the_guard_is_on() {
        run_test_in_subprocess(
            "cli_remote::tests::set_package_meta_person_changes_refuse_a_devel_project_target_when_the_guard_is_on_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    /// Helper run only as a subprocess by `set_package_meta_person_changes_force_bypasses_the_devel_project_guard`: the guard
    /// reads its opt-in from the process environment, which cannot
    /// be set in-process without changing what other tests in the
    /// shared process read. Run directly it does nothing.
    #[test]
    fn set_package_meta_person_changes_force_bypasses_the_devel_project_guard_subprocess_helper() {
        if crate::env::var("GEectl_GUARD_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:tools/foo/_meta",
                "<package name=\"foo\" project=\"devel:tools\"><title>Old title</title><person userid=\"alice\" role=\"maintainer\"/></package>",
            )
            .with_put(
                "https://api.opensuse.org/source/devel:tools/foo/_meta",
                "<status code=\"ok\" />",
            );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let flags = PackageMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel_project: None,
            devel_package: None,
            add_person: vec![RoleGrant::person("bob", "maintainer")],
            remove_person: vec!["alice".to_string()],
        };
        let removals = vec![("alice".to_string(), vec!["maintainer".to_string()])];
        assert!(
            apply_package_person_changes(
                &client,
                "devel:tools",
                "foo",
                &removals,
                &flags,
                &DryRun::new(false),
                DevelGuardBypass::Bypass,
            )
            .is_ok()
        );
        // One PUT per person change: the removal, then the add.
        assert_eq!(http.put_calls().len(), 2);
    }
    #[test]
    fn set_package_meta_person_changes_force_bypasses_the_devel_project_guard() {
        run_test_in_subprocess(
            "cli_remote::tests::set_package_meta_person_changes_force_bypasses_the_devel_project_guard_subprocess_helper",
            &[
                ("GEECTL_GUARD_DEVEL_WRITES", "1"),
                ("GEectl_GUARD_SUBPROCESS", "1"),
            ],
        );
    }

    #[test]
    fn update_package_meta_from_spec_parses_optional_spec() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "update-package-meta-from-spec",
            "P",
            "K",
            "--spec",
            "vim.spec",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::UpdatePackageMetaFromSpec {
                project,
                package,
                spec: Some(spec),
                force,
            } if project == "P" && package == "K" && spec == "vim.spec" && !force
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "update-package-meta-from-spec",
            "P",
            "K",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::UpdatePackageMetaFromSpec { spec: None, .. }
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "update-package-meta-from-spec",
            "P",
            "K",
            "--force",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::UpdatePackageMetaFromSpec { force: true, .. }
        ));
    }

    #[test]
    fn merge_project_meta_keeps_unmentioned_fields() {
        let current = sample_project_meta();
        let flags = ProjectMetaFlags {
            title: Some("New title".to_string()),
            description: None,
            url: None,
            scmsync: Some("https://github.com/openSUSE/factory.git".to_string()),
            devel_project: None,
            kind: None,
            add_person: vec![],
            remove_person: vec![],
        };
        let merged = merge_project_meta(&current, &flags).unwrap();
        assert_eq!(merged.title, Some("New title".to_string()));
        assert_eq!(
            merged.description,
            Some("The rolling distribution".to_string())
        );
        assert_eq!(merged.url, Some("https://www.opensuse.org".to_string()));
        assert_eq!(
            merged.scmsync,
            Some("https://github.com/openSUSE/factory.git".to_string())
        );
        assert_eq!(merged.devel, None);
        assert_eq!(merged.persons, current.persons);
        assert_eq!(merged.repositories, current.repositories);
    }

    #[test]
    fn merge_project_meta_normalizes_a_standard_kind_to_absent() {
        // --kind standard means "no kind" — the server stores
        // nothing — so the merge normalizes it away and the result
        // payload never echoes "standard".
        let current = sample_project_meta();
        let flags = ProjectMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            devel_project: None,
            kind: Some("standard".to_string()),
            add_person: vec![],
            remove_person: vec![],
        };
        let merged = merge_project_meta(&current, &flags).unwrap();
        assert_eq!(merged.kind, None);
    }

    #[test]
    fn merge_package_meta_defaults_devel_package_to_the_package_name() {
        let current = PackageMeta {
            name: "vim".to_string(),
            project: "P".to_string(),
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel: None,
            persons: vec![],
            groups: vec![],
            build: vec![],
        };
        let flags = PackageMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel_project: Some("devel:languages:vim".to_string()),
            devel_package: None,
            add_person: vec![],
            remove_person: vec![],
        };
        let merged = merge_package_meta(&current, &flags).unwrap();
        assert_eq!(
            merged.devel,
            Some(("devel:languages:vim".to_string(), "vim".to_string()))
        );
    }

    #[test]
    fn merge_package_meta_devel_package_alone_needs_a_devel_project() {
        let current = PackageMeta {
            name: "vim".to_string(),
            project: "P".to_string(),
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel: None,
            persons: vec![],
            groups: vec![],
            build: vec![],
        };
        let flags = PackageMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel_project: None,
            devel_package: Some("other".to_string()),
            add_person: vec![],
            remove_person: vec![],
        };
        // Both modes reject the pair: live reads the current meta and
        // finds no devel project; dry-run never reads the current meta,
        // so the pair is an error there too.
        let err = merge_package_meta(&current, &flags).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // With a devel project already set on the package, the pair
        // resolves against it.
        let current = PackageMeta {
            devel: Some(("devel:languages:vim".to_string(), "vim".to_string())),
            ..current
        };
        let merged = merge_package_meta(&current, &flags).unwrap();
        assert_eq!(
            merged.devel,
            Some(("devel:languages:vim".to_string(), "other".to_string()))
        );
    }

    #[test]
    fn meta_fields_rejects_an_empty_flag_set() {
        let project_flags = ProjectMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            devel_project: None,
            kind: None,
            add_person: vec![],
            remove_person: vec![],
        };
        assert!(project_meta_fields(&project_flags).is_err());
        let package_flags = PackageMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel_project: None,
            devel_package: None,
            add_person: vec![],
            remove_person: vec![],
        };
        assert!(package_meta_fields(&package_flags).is_err());
    }

    #[test]
    fn parse_person_roles_splits_login_and_role() {
        let grants =
            parse_person_roles(&["alice:maintainer".to_string(), "bob:reviewer".to_string()])
                .unwrap();
        assert_eq!(grants.len(), 2);
        assert_eq!(grants[0].person.as_deref(), Some("alice"));
        assert_eq!(grants[0].role, "maintainer");
        assert_eq!(grants[1].person.as_deref(), Some("bob"));
        assert_eq!(grants[1].role, "reviewer");
        assert!(parse_person_roles(&["alice".to_string()]).is_err());
        assert!(parse_person_roles(&[":maintainer".to_string()]).is_err());
        assert!(parse_person_roles(&["alice:".to_string()]).is_err());
        assert!(parse_person_roles(&["".to_string()]).is_err());
    }

    #[test]
    fn validate_person_logins_rejects_an_invalid_login() {
        assert!(validate_person_logins(&["alice".to_string()]).is_ok());
        // The server-valid logins the old narrower shape refused.
        assert!(validate_person_logins(&["_alice".to_string()]).is_ok());
        assert!(validate_person_logins(&["a+b".to_string()]).is_ok());
        assert!(validate_person_logins(&[".alice".to_string()]).is_ok());
        // A space is server-valid, so "bad login" is a login now.
        assert!(validate_person_logins(&["bad login".to_string()]).is_ok());
        assert!(validate_person_logins(&["".to_string()]).is_err());
        assert!(validate_person_logins(&["a".to_string()]).is_err());
        assert!(validate_person_logins(&["a/b".to_string()]).is_err());
        assert!(validate_person_logins(&["a:b".to_string()]).is_err());
    }

    #[test]
    fn meta_fields_sanitize_a_reasserted_credentialed_url() {
        // A flag naming the held value is never re-validated, so a
        // stored credentialed URL reaches this list: the list renders
        // into the result line and the payload, so it redacts.
        let flags = ProjectMetaFlags {
            title: None,
            description: None,
            url: Some("https://user:MARKER@example.com/foo".to_string()),
            scmsync: Some("https://user:MARKER@github.com/openSUSE/foo".to_string()),
            devel_project: None,
            kind: None,
            add_person: vec![],
            remove_person: vec![],
        };
        assert_eq!(
            project_meta_fields(&flags).unwrap(),
            vec![
                "url: https://example.com/foo".to_string(),
                "scmsync: https://github.com/openSUSE/foo".to_string(),
            ]
        );
        let flags = PackageMetaFlags {
            title: None,
            description: None,
            url: Some("https://user:MARKER@example.com/foo".to_string()),
            scmsync: Some("https://user:MARKER@github.com/openSUSE/foo".to_string()),
            releasename: None,
            devel_project: None,
            devel_package: None,
            add_person: vec![],
            remove_person: vec![],
        };
        assert_eq!(
            package_meta_fields(&flags).unwrap(),
            vec![
                "url: https://example.com/foo".to_string(),
                "scmsync: https://github.com/openSUSE/foo".to_string(),
            ]
        );
    }

    #[test]
    fn set_project_meta_result_sanitizes_reasserted_fields() {
        // The F1 defect: the fields list carried the raw flag value
        // into the text line and the payload's fields, even though
        // the payload's url/scmsync keys were sanitized.
        let flags = ProjectMetaFlags {
            title: None,
            description: None,
            url: Some("https://user:MARKER@example.com/foo".to_string()),
            scmsync: Some("https://user:MARKER@github.com/openSUSE/foo#main".to_string()),
            devel_project: None,
            kind: None,
            add_person: vec![],
            remove_person: vec![],
        };
        let fields = project_meta_fields(&flags).unwrap();
        let mut meta = sample_project_meta();
        meta.url = Some("https://user:MARKER@example.com/foo".to_string());
        meta.scmsync = Some("https://user:MARKER@github.com/openSUSE/foo#main".to_string());
        let CommandOutput { payload, text, .. } =
            set_project_meta_result(&meta, &fields, false, None, None);
        assert!(!payload.to_string().contains("MARKER"), "{payload}");
        assert!(!text.contains("MARKER"), "{text}");
        assert!(text.contains("url: https://example.com/foo"));
        assert!(text.contains("scmsync: https://github.com/openSUSE/foo#main"));
    }

    #[test]
    fn set_package_meta_result_sanitizes_reasserted_fields() {
        let flags = PackageMetaFlags {
            title: None,
            description: None,
            url: Some("https://user:MARKER@example.com/foo".to_string()),
            scmsync: Some("https://user:MARKER@github.com/openSUSE/foo#main".to_string()),
            releasename: None,
            devel_project: None,
            devel_package: None,
            add_person: vec![],
            remove_person: vec![],
        };
        let fields = package_meta_fields(&flags).unwrap();
        let mut meta = empty_package_meta("home:alice", "foo");
        meta.url = Some("https://user:MARKER@example.com/foo".to_string());
        meta.scmsync = Some("https://user:MARKER@github.com/openSUSE/foo#main".to_string());
        let CommandOutput { payload, text, .. } = set_package_meta_result(
            &meta,
            &fields,
            DevelGuardBypass::from_flag(false),
            false,
            None,
            None,
        );
        assert!(!payload.to_string().contains("MARKER"), "{payload}");
        assert!(!text.contains("MARKER"), "{text}");
        assert!(text.contains("url: https://example.com/foo"));
        assert!(text.contains("scmsync: https://github.com/openSUSE/foo#main"));
    }

    #[test]
    fn meta_fields_lists_person_changes() {
        let flags = ProjectMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            devel_project: None,
            kind: None,
            add_person: vec![RoleGrant::person("alice", "maintainer")],
            remove_person: vec!["bob".to_string()],
        };
        assert_eq!(
            project_meta_fields(&flags).unwrap(),
            vec![
                "add-person: alice:maintainer".to_string(),
                "remove-person: bob".to_string(),
            ]
        );
        let flags = PackageMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel_project: None,
            devel_package: None,
            add_person: vec![RoleGrant::person("alice", "bugowner")],
            remove_person: vec![],
        };
        assert_eq!(
            package_meta_fields(&flags).unwrap(),
            vec!["add-person: alice:bugowner".to_string()]
        );
    }

    #[test]
    fn roles_of_person_deduplicates_in_meta_order() {
        let persons = vec![
            NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            },
            NamedRole {
                name: "bob".to_string(),
                role: "reviewer".to_string(),
                email: None,
                realname: None,
            },
            NamedRole {
                name: "alice".to_string(),
                role: "reviewer".to_string(),
                email: None,
                realname: None,
            },
            NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            },
        ];
        assert_eq!(
            roles_of_person(&persons, "alice"),
            vec!["maintainer", "reviewer"]
        );
        assert!(roles_of_person(&persons, "carol").is_empty());
    }

    #[test]
    fn validate_person_roles_rejects_an_unknown_role() {
        assert!(
            validate_person_roles(&[RoleGrant::person("alice", "maintainer")], "project \"P\"")
                .is_ok()
        );
        let err = validate_person_roles(&[RoleGrant::person("alice", "admin")], "project \"P\"")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.context,
            "invalid OBS role \"admin\" for project \"P\"; roles are maintainer, bugowner, reviewer, downloader, reader"
        );
    }

    #[test]
    fn plan_project_removals_refuses_the_last_maintainer_and_an_unknown_login() {
        let mut meta = sample_project_meta();
        // alice is the only maintainer: removing her is refused.
        assert!(
            plan_project_removals("openSUSE:Factory", &meta, &["alice".to_string()], &[]).is_err()
        );
        // bob holds no role: an error, never a silent no-op.
        assert!(
            plan_project_removals("openSUSE:Factory", &meta, &["bob".to_string()], &[]).is_err()
        );
        // With a second maintainer, removing alice plans her roles.
        meta.persons.push(NamedRole {
            name: "bob".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        });
        assert_eq!(
            plan_project_removals("openSUSE:Factory", &meta, &["alice".to_string()], &[]).unwrap(),
            vec![("alice".to_string(), vec!["maintainer".to_string()])]
        );
    }

    #[test]
    fn plan_package_removals_allows_the_last_maintainer() {
        let meta = PackageMeta {
            name: "vim".to_string(),
            project: "P".to_string(),
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel: None,
            persons: vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            groups: vec![],
            build: vec![],
        };
        assert_eq!(
            plan_package_removals("P", "vim", &meta, &["alice".to_string()]).unwrap(),
            vec![("alice".to_string(), vec!["maintainer".to_string()])]
        );
        assert!(plan_package_removals("P", "vim", &meta, &["bob".to_string()]).is_err());
    }

    #[test]
    fn parse_person_roles_rejects_an_invalid_login_and_dedupes_repeats() {
        assert!(parse_person_roles(&["a/b:maintainer".to_string()]).is_err());
        let grants = parse_person_roles(&[
            "alice:maintainer".to_string(),
            "alice:maintainer".to_string(),
            "alice:reviewer".to_string(),
        ])
        .unwrap();
        assert_eq!(grants.len(), 2);
        assert_eq!(grants[0].role, "maintainer");
        assert_eq!(grants[1].role, "reviewer");
    }

    #[test]
    fn dedupe_logins_keeps_the_first_occurrence() {
        assert_eq!(
            dedupe_logins(vec![
                "bob".to_string(),
                "alice".to_string(),
                "bob".to_string()
            ]),
            vec!["bob".to_string(), "alice".to_string()]
        );
    }

    /// Write `contents` to a fresh temp file and return its path;
    /// the caller removes it. The name carries the process id and
    /// a counter so parallel tests never share a file.
    fn write_temp_meta_file(contents: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = crate::env::temp_dir().join(format!(
            "geectl-from-file-test-{}-{n}.xml",
            std::process::id()
        ));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn read_project_meta_file_parses_the_whole_document() {
        let path = write_temp_meta_file(
            "<project name=\"home:alice\">\
             <title>Alice</title>\
             <description>Home project</description>\
             <url>https://example.org</url>\
             <devel project=\"openSUSE:Factory\"/>\
             <person userid=\"alice\" role=\"maintainer\"/>\
             <repository name=\"standard\">\
             <path project=\"openSUSE:Factory\" repository=\"standard\"/>\
             <arch>x86_64</arch>\
             </repository></project>",
        );
        let meta = read_project_meta_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(meta.name, "home:alice");
        assert_eq!(meta.title.as_deref(), Some("Alice"));
        assert_eq!(meta.description.as_deref(), Some("Home project"));
        assert_eq!(meta.url.as_deref(), Some("https://example.org"));
        assert_eq!(meta.devel.as_deref(), Some("openSUSE:Factory"));
        assert_eq!(meta.persons.len(), 1);
        assert_eq!(meta.persons[0].name, "alice");
        assert_eq!(meta.repositories.len(), 1);
        assert_eq!(meta.repositories[0].name, "standard");
        assert_eq!(meta.repositories[0].arch, vec!["x86_64".to_string()]);
    }

    #[test]
    fn read_project_meta_file_missing_file_names_the_path() {
        let path = crate::env::temp_dir().join(format!(
            "geectl-from-file-test-no-such-file-{}.xml",
            std::process::id()
        ));
        let err = read_project_meta_file(&path).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("cannot read "));
        assert!(err.context.contains(&path.display().to_string()));
    }

    #[test]
    fn read_project_meta_file_malformed_names_the_file() {
        let path = write_temp_meta_file("not a meta document");
        let err = read_project_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.context,
            format!(
                "cannot parse meta file {}: not a <project> document",
                path.display()
            )
        );
    }

    #[test]
    fn read_project_meta_file_carries_an_unknown_json_kind() {
        // A kind the server gains later round-trips through a file: never validated at read.
        let path = write_temp_meta_file(r#"{"name": "home:alice", "kind": "future-kind"}"#);
        let meta = read_project_meta_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(meta.kind.as_deref(), Some("future-kind"));
    }

    #[test]
    fn read_project_meta_file_carries_an_unknown_xml_kind() {
        // Same rule, XML form: an unknown kind is carried, not rejected.
        let path = write_temp_meta_file(
            "<project name=\"home:alice\" kind=\"future-kind\"><title>Alice</title></project>",
        );
        let meta = read_project_meta_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(meta.kind.as_deref(), Some("future-kind"));
    }

    #[test]
    fn read_project_meta_file_carries_an_invalid_maintenance_entry() {
        // The file is the desired state: a retained entry is never the read's to judge.
        for text in [
            r#"{"name": "home:alice", "maintenance": ["foo/bar"]}"#,
            "<project name=\"home:alice\"><title>Alice</title><maintenance><maintains project=\"foo/bar\"/></maintenance></project>",
        ] {
            let path = write_temp_meta_file(text);
            let meta = read_project_meta_file(&path).unwrap();
            let _ = std::fs::remove_file(&path);
            assert_eq!(meta.maintenance, vec!["foo/bar".to_string()]);
        }
    }

    #[test]
    fn read_project_meta_file_carries_an_invalid_devel() {
        // Same rule as maintenance, for devel: a retained value is never the read's to judge, in either format.
        for text in [
            r#"{"name": "home:alice", "devel": "foo/bar"}"#,
            "<project name=\"home:alice\"><title>Alice</title><devel project=\"foo/bar\"/></project>",
        ] {
            let path = write_temp_meta_file(text);
            let meta = read_project_meta_file(&path).unwrap();
            let _ = std::fs::remove_file(&path);
            assert_eq!(meta.devel.as_deref(), Some("foo/bar"));
        }
    }

    #[test]
    fn read_project_meta_file_rejects_a_package_json_document() {
        let path =
            write_temp_meta_file(r#"{"name": "foo", "project": "home:alice", "title": "Foo"}"#);
        let err = read_project_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.context,
            format!(
                "cannot parse meta file {}: the file holds package meta, not project meta",
                path.display()
            )
        );
    }

    #[test]
    fn read_project_meta_file_rejects_a_repository_without_a_name() {
        let path = write_temp_meta_file(
            "<project name=\"home:alice\">\
             <repository><arch>x86_64</arch></repository></project>",
        );
        let err = read_project_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("<repository> without name"));
    }

    #[test]
    fn read_project_meta_file_rejects_an_unterminated_element() {
        // The project-level gate catches the unterminated child
        // before the descendant readers do, so the rejection names
        // the element and its offset; the file error keeps only the
        // detail.

        let path = write_temp_meta_file(
            "<project name=\"home:alice\">\
             <person userid=\"alice\" role=\"maintainer\"></project>",
        );
        let err = read_project_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.context,
            format!(
                "cannot parse meta file {}: unterminated <person> in <project> at offset 0",
                path.display()
            )
        );
    }

    #[test]
    fn read_project_meta_file_rejects_a_person_without_a_userid() {
        // The parse skips a role-less element, as for a server
        // response; the file check rejects it and names the file.
        let path = write_temp_meta_file(
            "<project name=\"home:alice\">\
             <person role=\"maintainer\"/></project>",
        );
        let err = read_project_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.context,
            format!(
                "cannot parse meta file {}: <person> without userid",
                path.display()
            )
        );
    }

    #[test]
    fn read_project_meta_file_rejects_a_person_without_a_role() {
        let path = write_temp_meta_file(
            "<project name=\"home:alice\">\
             <person userid=\"alice\"/></project>",
        );
        let err = read_project_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.context,
            format!(
                "cannot parse meta file {}: <person> without role",
                path.display()
            )
        );
    }

    #[test]
    fn read_project_meta_file_carries_an_unknown_role() {
        // The read judges shape only: an unknown role is carried
        // through, and the write refuses it only when the set
        // actually changes it.
        let path = write_temp_meta_file(
            "<project name=\"home:alice\">\
             <person userid=\"alice\" role=\"wizard\"/></project>",
        );
        let meta = read_project_meta_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(meta.persons.len(), 1);
        assert_eq!(meta.persons[0].name, "alice");
        assert_eq!(meta.persons[0].role, "wizard");
    }

    #[test]
    fn read_project_meta_file_carries_an_unknown_json_role() {
        // The read judges shape only: an unknown role is carried
        // through, and the write refuses it only when the set
        // actually changes it.
        let path = write_temp_meta_file(
            r#"{"name": "home:alice",
            "persons": [{"name": "alice", "role": "wizard", "email": null}],
            "groups": []}"#,
        );
        let meta = read_project_meta_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(meta.persons.len(), 1);
        assert_eq!(meta.persons[0].name, "alice");
        assert_eq!(meta.persons[0].role, "wizard");
    }

    #[test]
    fn read_project_meta_file_rejects_a_group_without_a_groupid() {
        let path = write_temp_meta_file(
            "<project name=\"home:alice\">\
             <group role=\"maintainer\"/></project>",
        );
        let err = read_project_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.context,
            format!(
                "cannot parse meta file {}: <group> without groupid",
                path.display()
            )
        );
    }

    #[test]
    fn read_package_meta_file_parses_the_whole_document() {
        let path = write_temp_meta_file(
            "<package name=\"vim\" project=\"home:alice\">\
             <title>Vim</title>\
             <url>https://example.org/vim</url>\
             <releasename>vim</releasename>\
             <devel project=\"devel:languages:vim\" package=\"vim\"/>\
             <person userid=\"alice\" role=\"maintainer\"/>\
             </package>",
        );
        let meta = read_package_meta_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(meta.name, "vim");
        assert_eq!(meta.project, "home:alice");
        assert_eq!(meta.title.as_deref(), Some("Vim"));
        assert_eq!(meta.releasename.as_deref(), Some("vim"));
        assert_eq!(
            meta.devel,
            Some(("devel:languages:vim".to_string(), "vim".to_string()))
        );
        assert_eq!(meta.persons.len(), 1);
    }

    #[test]
    fn read_package_meta_file_rejects_a_project_document() {
        let path = write_temp_meta_file("<project name=\"home:alice\"></project>");
        let err = read_package_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.context,
            format!(
                "cannot parse meta file {}: not a <package> document",
                path.display()
            )
        );
    }

    #[test]
    fn read_project_meta_file_rejects_a_package_document() {
        let path = write_temp_meta_file("<package name=\"vim\" project=\"home:alice\"></package>");
        let err = read_project_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.context,
            format!(
                "cannot parse meta file {}: not a <project> document",
                path.display()
            )
        );
    }

    #[test]
    fn read_package_meta_file_rejects_a_person_without_a_role() {
        // The file check runs on the package reader too.
        let path = write_temp_meta_file(
            "<package name=\"vim\" project=\"home:alice\">\
             <person userid=\"alice\"/></package>",
        );
        let err = read_package_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.context,
            format!(
                "cannot parse meta file {}: <person> without role",
                path.display()
            )
        );
    }

    #[test]
    fn package_meta_read_uses_the_authenticated_route_with_credentials() {
        // With credentials configured the read takes the authenticated
        // route, never the public one: the public route keeps answering
        // 404 for a package created after an earlier read of the same
        // name, while the authenticated route sees it at once. The
        // authenticated body also carries the `<scmsync>` the public
        // route omits.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>Foo</title><scmsync>https://example.org/foo#main</scmsync></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let meta = client.package_meta("openSUSE:Factory", "foo").unwrap();
        assert_eq!(meta.name, "foo");
        assert_eq!(meta.project, "openSUSE:Factory");
        assert_eq!(
            meta.scmsync.as_deref(),
            Some("https://example.org/foo#main")
        );
        assert!(http.get_calls().contains(&(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
            true
        )));
        assert!(
            !http.get_calls().iter().any(|(url, _)| url
                == "https://api.opensuse.org/public/source/openSUSE:Factory/foo/_meta"),
            "the credentialed package-meta read must not use the public route: {:?}",
            http.get_calls()
        );
    }

    fn full_project_meta() -> ProjectMeta {
        ProjectMeta {
            name: "home:alice".to_string(),
            kind: Some("maintenance".to_string()),
            title: Some("Alice".to_string()),
            description: Some("Home project".to_string()),
            url: Some("https://example.org".to_string()),
            scmsync: None,
            devel: Some("openSUSE:Factory".to_string()),
            persons: vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            groups: vec![NamedRole {
                name: "factory".to_string(),
                role: "reviewer".to_string(),
                email: None,
                realname: None,
            }],
            repositories: vec![Repository {
                name: "standard".to_string(),
                arch: vec!["x86_64".to_string(), "aarch64".to_string()],
                paths: vec![("openSUSE:Factory".to_string(), "standard".to_string())],
                rebuild: Some("local".to_string()),
                block: Some("all".to_string()),
                linkedbuild: Some("all".to_string()),
                downloads: vec![RepositoryDownload {
                    arch: Some("x86_64".to_string()),
                    url: "https://example.org/repo".to_string(),
                    repotype: Some("rpmmd".to_string()),
                    archfilter: None,
                    pubkey: None,
                    master: Some(DownloadMaster {
                        url: "https://example.org/master".to_string(),
                        sslfingerprint: Some("AA:BB".to_string()),
                    }),
                }],
                release_targets: vec![ReleaseTarget {
                    project: "openSUSE:Factory".to_string(),
                    repository: "snapshot".to_string(),
                    trigger: Some("manual".to_string()),
                }],
                hostsystem: vec![("openSUSE:Factory".to_string(), "standard".to_string())],
            }],
            maintenance: vec!["openSUSE:Factory".to_string()],
        }
    }

    #[test]
    fn repository_json_carries_the_full_shape() {
        let meta = full_project_meta();
        let payload = project_meta_json(&meta);
        let repo = &payload["repositories"][0];
        assert_eq!(repo["rebuild"], "local");
        assert_eq!(repo["block"], "all");
        assert_eq!(repo["linkedbuild"], "all");
        assert_eq!(repo["downloads"][0]["url"], "https://example.org/repo");
        assert_eq!(repo["downloads"][0]["repotype"], "rpmmd");
        assert_eq!(repo["downloads"][0]["master"]["sslfingerprint"], "AA:BB");
        assert_eq!(repo["release_targets"][0]["trigger"], "manual");
        assert_eq!(repo["hostsystem"][0]["project"], "openSUSE:Factory");
    }

    #[test]
    fn project_meta_json_round_trips_through_the_file() {
        // The get side and the whole-file set side agree: the
        // emitted JSON parses back to the meta it came from, with
        // no field dropped.
        let meta = full_project_meta();
        let text = serde_json::to_string(&project_meta_json(&meta)).unwrap();
        let parsed = project_meta_from_json(&text).unwrap();
        assert_eq!(parsed, meta);
    }

    #[test]
    fn meta_show_sanitizes_a_credentialed_stored_url() {
        // OCR on #1255: meta show renders the stored url/scmsync
        // verbatim in both the text lines and the JSON payload, so
        // a pre-existing credentialed value echoes in a read.
        let mut project = full_project_meta();
        project.url = Some("https://user:MARKER@example.org/page".to_string());
        project.scmsync = Some("https://user:MARKER@example.org/repo#main".to_string());
        let text = render_project_meta(&project);
        assert!(
            !text.contains("MARKER"),
            "project text must not echo the credential; text: {text}"
        );
        assert!(
            text.contains("https://example.org/repo#main"),
            "project text must still name the sanitized repo; text: {text}"
        );
        let json = serde_json::to_string(&project_meta_json(&project)).unwrap();
        assert!(
            !json.contains("MARKER"),
            "project JSON must not echo the credential; json: {json}"
        );
        assert!(
            json.contains("https://example.org/repo#main"),
            "project JSON must still name the sanitized repo; json: {json}"
        );
        let mut package = empty_package_meta("home:alice", "foo");
        package.url = Some("https://user:MARKER@example.org/page".to_string());
        package.scmsync = Some("https://user:MARKER@example.org/repo#main".to_string());
        let text = render_package_meta(&package);
        assert!(
            !text.contains("MARKER"),
            "package text must not echo the credential; text: {text}"
        );
        assert!(
            text.contains("https://example.org/repo#main"),
            "package text must still name the sanitized repo; text: {text}"
        );
        let json = serde_json::to_string(&package_meta_json(&package)).unwrap();
        assert!(
            !json.contains("MARKER"),
            "package JSON must not echo the credential; json: {json}"
        );
        assert!(
            json.contains("https://example.org/repo#main"),
            "package JSON must still name the sanitized repo; json: {json}"
        );
    }

    #[test]
    fn read_project_meta_file_parses_the_typed_json() {
        let path = write_temp_meta_file(
            r#"{"name": "home:alice", "kind": "maintenance", "title": "Alice",
            "description": "Home project", "url": "https://example.org",
            "scmsync": null, "devel": "openSUSE:Factory",
            "maintenance": ["openSUSE:Factory"],
            "persons": [{"name": "alice", "role": "maintainer", "email": null}],
            "groups": [{"name": "factory", "role": "reviewer", "email": null}],
            "repositories": [{"name": "standard",
            "arch": ["x86_64", "aarch64"],
            "paths": [{"project": "openSUSE:Factory", "repository": "standard"}],
            "rebuild": "local", "block": "all", "linkedbuild": "all",
            "downloads": [{"arch": "x86_64", "url": "https://example.org/repo",
            "repotype": "rpmmd", "archfilter": null, "pubkey": null,
            "master": {"url": "https://example.org/master", "sslfingerprint": "AA:BB"}}],
            "release_targets": [{"project": "openSUSE:Factory", "repository": "snapshot", "trigger": "manual"}],
            "hostsystem": [{"project": "openSUSE:Factory", "repository": "standard"}]}]}"#,
        );
        let meta = read_project_meta_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(meta, full_project_meta());
    }

    #[test]
    fn project_meta_from_json_rejects_blank_required_strings() {
        // A blank required string is a misspelling of absent: the
        // live write rejects it, so the parse must too — otherwise
        // a dry run reports success for a file the live write
        // refuses.
        for json in [
            r#"{"name": " ", "title": null}"#,
            r#"{"name": "home:alice", "repositories": [{"name": "", "arch": []}]}"#,
            r#"{"name": "home:alice", "repositories": [{"name": "standard", "downloads": [{"arch": "x86_64", "url": " ", "repotype": "rpmmd"}]}]}"#,
            r#"{"name": "home:alice", "repositories": [{"name": "standard", "downloads": [{"arch": "x86_64", "url": "https://example.org/repo", "repotype": "rpmmd", "master": {"url": ""}}]}]}"#,
        ] {
            let err = project_meta_from_json(json).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.context.contains("must not be blank"), "{}", err.context);
        }
    }

    #[test]
    fn project_meta_from_json_carries_an_unknown_kind() {
        // An unknown kind is carried, not rejected: judged only when the write would change it.
        let meta =
            project_meta_from_json(r#"{"name": "home:alice", "kind": "bogus-kind"}"#).unwrap();
        assert_eq!(meta.kind.as_deref(), Some("bogus-kind"));
    }

    #[test]
    fn project_meta_from_json_normalizes_standard_kind_to_absent() {
        // Kind "standard" is absent in canonical form, so the
        // JSON parse normalizes it away like the XML parse.
        let meta = project_meta_from_json(r#"{"name": "home:alice", "kind": "standard"}"#).unwrap();
        assert_eq!(meta.kind, None);
    }

    #[test]
    fn project_meta_from_json_rejects_a_blank_download_arch_repotype_or_arch() {
        // The download arch and repotype are optional in the JSON
        // shape but required by the live write, and a repository
        // arch entry must be a valid name live: blank is a
        // misspelling of absent in all three.
        for json in [
            r#"{"name": "home:alice", "repositories": [{"name": "standard", "downloads": [{"arch": " ", "url": "https://example.org/repo", "repotype": "rpmmd"}]}]}"#,
            r#"{"name": "home:alice", "repositories": [{"name": "standard", "downloads": [{"arch": "x86_64", "url": "https://example.org/repo", "repotype": ""}]}]}"#,
            r#"{"name": "home:alice", "repositories": [{"name": "standard", "arch": [""]}]}"#,
        ] {
            let err = project_meta_from_json(json).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.context.contains("must not be blank"), "{}", err.context);
        }
    }

    #[test]
    fn project_meta_from_json_defers_an_unknown_download_repotype_to_the_write() {
        // A repotype outside the server's enumeration parses: the write judges only changed groups, so a held value round-trips instead of failing at parse. The write refusal is pinned by `set_project_meta_rejects_an_unknown_download_repotype`.
        let meta = project_meta_from_json(
            r#"{"name": "home:alice", "repositories": [{"name": "standard", "downloads": [{"arch": "x86_64", "url": "https://example.org/repo", "repotype": "banana"}]}]}"#,
        )
        .unwrap();
        assert_eq!(meta.repositories.len(), 1);
        assert_eq!(meta.repositories[0].downloads.len(), 1);
        assert_eq!(
            meta.repositories[0].downloads[0].repotype.as_deref(),
            Some("banana")
        );
    }

    #[test]
    fn project_meta_from_json_reads_a_blank_repository_flag_as_absent() {
        // The XML side filters blank attributes, so a
        // whitespace-only flag reads as absent in JSON too — not
        // as Some(" ").
        let meta = project_meta_from_json(
            r#"{"name": "home:alice", "repositories": [{"name": "standard",
            "arch": ["x86_64"],
            "paths": [{"project": "openSUSE:Factory", "repository": "standard"}],
            "rebuild": " ", "block": "", "linkedbuild": null}]}"#,
        )
        .unwrap();
        let repository = &meta.repositories[0];
        assert!(repository.rebuild.is_none());
        assert!(repository.block.is_none());
        assert!(repository.linkedbuild.is_none());
    }

    #[test]
    fn project_meta_from_json_reads_blank_optional_strings_as_absent() {
        // The XML side filters blank attributes, so a
        // whitespace-only optional string reads as absent in JSON
        // too — not as Some(" ").
        let meta = project_meta_from_json(
            r#"{"name": "home:alice", "url": " ", "scmsync": " ", "devel": " ",
            "repositories": [{"name": "standard", "arch": ["x86_64"],
            "downloads": [{"arch": "x86_64", "url": "https://example.com", "repotype": "rpmmd",
            "archfilter": " ", "pubkey": " ",
            "master": {"url": "https://master.example.com", "sslfingerprint": " "}}],
            "release_targets": [{"project": "openSUSE:Leap:15.6", "repository": "standard", "trigger": " "}]}]}"#,
        )
        .unwrap();
        assert!(meta.url.is_none());
        assert!(meta.scmsync.is_none());
        assert!(meta.devel.is_none());
        let repository = &meta.repositories[0];
        let download = &repository.downloads[0];
        assert!(download.archfilter.is_none());
        assert!(download.pubkey.is_none());
        assert!(download.master.as_ref().unwrap().sslfingerprint.is_none());
        assert!(repository.release_targets[0].trigger.is_none());
    }

    #[test]
    fn project_meta_from_json_reads_nbsp_attribute_fields_as_absent() {
        // Attribute-mapped fields use the attribute blank rule (Unicode whitespace), like `xml_attr_non_blank` on the XML side.
        let meta = project_meta_from_json(
            r#"{"name": "home:alice", "kind": "\u00a0",
            "repositories": [{"name": "standard", "arch": ["x86_64"], "rebuild": "\u00a0",
            "downloads": [{"arch": "x86_64", "url": "https://example.com", "repotype": "rpmmd",
            "master": {"url": "https://master.example.com", "sslfingerprint": "\u00a0"}}],
            "release_targets": [{"project": "openSUSE:Leap:15.6", "repository": "standard", "trigger": "\u00a0"}]}]}"#,
        )
        .unwrap();
        assert!(meta.kind.is_none());
        let repository = &meta.repositories[0];
        assert!(repository.rebuild.is_none());
        let download = &repository.downloads[0];
        assert!(download.master.as_ref().unwrap().sslfingerprint.is_none());
        assert!(repository.release_targets[0].trigger.is_none());
        // The download arch and repotype are required, so an NBSP value fails the blank pre-check like any other blank.
        for (field, value) in [("arch", "\u{a0}"), ("repotype", "\u{a0}")] {
            let other = if field == "arch" { "repotype" } else { "arch" };
            let other_value = if field == "arch" { "rpmmd" } else { "x86_64" };
            let json = format!(
                r#"{{"name": "home:alice",
                "repositories": [{{"name": "standard", "arch": ["x86_64"],
                "downloads": [{{"{field}": "{value}", "url": "https://example.com", "{other}": "{other_value}"}}]}}]}}"#
            );
            let err = project_meta_from_json(&json).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.context.contains("must not be blank"), "{}", err.context);
        }
    }

    #[test]
    fn project_meta_from_json_defers_an_invalid_url_scmsync_or_devel_to_the_write() {
        // Only a value the write would change is judged: a legacy held value parses, so a byte-identical file round-trips.
        let meta = project_meta_from_json(
            r#"{"name": "home:alice", "url": "example.com/no-scheme", "scmsync": "not a scmsync url", "devel": "bad project"}"#,
        )
        .unwrap();
        assert_eq!(meta.url.as_deref(), Some("example.com/no-scheme"));
        assert_eq!(meta.scmsync.as_deref(), Some("not a scmsync url"));
        assert_eq!(meta.devel.as_deref(), Some("bad project"));
    }

    #[test]
    fn project_meta_from_json_reads_nbsp_attribute_mapped_fields_as_blank() {
        // The remaining attribute-mapped fields use the attribute rule too, like the XML side.
        for (json, needle) in [
            (r#"{"name": "\u00a0"}"#, "must not be blank"),
            (
                r#"{"name": "home:alice", "repositories": [{"name": "\u00a0"}]}"#,
                "must not be blank",
            ),
            (
                r#"{"name": "home:alice", "repositories": [{"name": "standard", "paths": [{"project": "\u00a0", "repository": "standard"}]}]}"#,
                "must not be blank",
            ),
            (
                r#"{"name": "home:alice", "repositories": [{"name": "standard", "release_targets": [{"project": "\u00a0", "repository": "standard"}]}]}"#,
                "must not be blank",
            ),
            (
                r#"{"name": "home:alice", "repositories": [{"name": "standard", "downloads": [{"url": "\u00a0"}]}]}"#,
                "must not be blank",
            ),
            (
                r#"{"name": "home:alice", "persons": [{"name": "\u00a0", "role": "maintainer"}]}"#,
                "must not be blank",
            ),
            (
                r#"{"name": "home:alice", "maintenance": ["\u00a0"]}"#,
                "must not be blank",
            ),
        ] {
            let err = project_meta_from_json(json).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{json}");
            assert!(err.context.contains(needle), "{}: {json}", err.context);
        }
        let meta = project_meta_from_json(
            r#"{"name": "home:alice", "devel": "\u00a0", "repositories": [{"name": "standard", "arch": ["x86_64"], "downloads": [{"arch": "x86_64", "url": "https://example.com", "repotype": "rpmmd", "archfilter": "\u00a0", "pubkey": "\u00a0"}]}]}"#,
        )
        .unwrap();
        assert!(meta.devel.is_none());
        let download = &meta.repositories[0].downloads[0];
        assert!(download.archfilter.is_none());
        assert!(download.pubkey.is_none());
    }

    #[test]
    fn package_meta_from_json_reads_nbsp_attribute_mapped_fields_as_blank() {
        // The package side follows the same rule: a required name or devel half fails as blank.
        for (json, needle) in [
            (
                r#"{"name": "\u00a0", "project": "home:alice"}"#,
                "must not be blank",
            ),
            (
                r#"{"name": "foo", "project": "\u00a0"}"#,
                "must not be blank",
            ),
            (
                r#"{"name": "foo", "project": "home:alice", "devel": {"project": "\u00a0", "package": "foo"}}"#,
                "must not be blank",
            ),
            (
                r#"{"name": "foo", "project": "home:alice", "devel": {"project": "devel:foo", "package": "\u00a0"}}"#,
                "must not be blank",
            ),
        ] {
            let err = package_meta_from_json(json).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{json}");
            assert!(err.context.contains(needle), "{}: {json}", err.context);
        }
    }

    #[test]
    fn project_meta_from_json_reads_nbsp_as_character_data() {
        // NBSP is character data, not blank: the XML side reads it as a value, so the JSON side must too.
        let meta = project_meta_from_json(r#"{"name": "home:alice", "title": "\u00a0"}"#).unwrap();
        assert_eq!(meta.title.as_deref(), Some("\u{a0}"));
    }

    #[test]
    fn package_meta_from_json_defers_an_invalid_devel_pair_to_the_write() {
        // Only a pair the write would change is judged: a legacy held pair parses, so a byte-identical file round-trips.
        let meta = package_meta_from_json(
            r#"{"name": "foo", "project": "home:alice", "devel": {"project": "devel:foo", "package": "bad package"}}"#,
        )
        .unwrap();
        assert_eq!(
            meta.devel,
            Some(("devel:foo".to_string(), "bad package".to_string()))
        );
    }

    #[test]
    fn merge_project_meta_rejects_an_invalid_url_flag() {
        let current = sample_project_meta();
        let flags = ProjectMetaFlags {
            title: None,
            description: None,
            url: Some("example.com/no-scheme".to_string()),
            scmsync: None,
            devel_project: None,
            kind: None,
            add_person: vec![],
            remove_person: vec![],
        };
        let err = merge_project_meta(&current, &flags).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("has no scheme"), "{}", err.context);
    }

    #[test]
    fn merge_project_meta_keeps_a_retained_invalid_devel_flag() {
        // A flag naming the value the server already holds is a no-op: the merge must not fail it as typed.
        let mut current = sample_project_meta();
        current.devel = Some("legacy/project".to_string());
        let flags = ProjectMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            devel_project: Some("legacy/project".to_string()),
            kind: None,
            add_person: vec![],
            remove_person: vec![],
        };
        let merged = merge_project_meta(&current, &flags).unwrap();
        assert_eq!(merged.devel.as_deref(), Some("legacy/project"));
    }

    #[test]
    fn merge_package_meta_rejects_an_invalid_devel_package_flag() {
        let current = PackageMeta {
            name: "vim".to_string(),
            project: "P".to_string(),
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel: Some(("devel:languages:vim".to_string(), "vim".to_string())),
            persons: vec![],
            groups: vec![],
            build: vec![],
        };
        let flags = PackageMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel_project: None,
            devel_package: Some("bad package".to_string()),
            add_person: vec![],
            remove_person: vec![],
        };
        let err = merge_package_meta(&current, &flags).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("invalid OBS package name"),
            "{}",
            err.context
        );
    }

    #[test]
    fn merge_package_meta_keeps_a_retained_invalid_devel_flag() {
        // A flag naming the value the server already holds is a no-op: the merge must not fail it as typed.
        let current = PackageMeta {
            name: "vim".to_string(),
            project: "P".to_string(),
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel: Some(("legacy/project".to_string(), "vim".to_string())),
            persons: vec![],
            groups: vec![],
            build: vec![],
        };
        let flags = PackageMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel_project: Some("legacy/project".to_string()),
            devel_package: Some("vim".to_string()),
            add_person: vec![],
            remove_person: vec![],
        };
        let merged = merge_package_meta(&current, &flags).unwrap();
        assert_eq!(
            merged.devel,
            Some(("legacy/project".to_string(), "vim".to_string()))
        );
    }

    #[test]
    fn merge_package_meta_rejects_a_kept_invalid_devel_half_when_the_pair_changes() {
        // The write validates the whole devel pair when it differs: current (A, "bad package") + --devel-project C must fail the merge, not the live write.
        let current = PackageMeta {
            name: "vim".to_string(),
            project: "P".to_string(),
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel: Some(("A".to_string(), "bad package".to_string())),
            persons: vec![],
            groups: vec![],
            build: vec![],
        };
        let flags = PackageMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel_project: Some("C".to_string()),
            devel_package: None,
            add_person: vec![],
            remove_person: vec![],
        };
        let err = merge_package_meta(&current, &flags).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("invalid OBS package name"),
            "{}",
            err.context
        );
    }

    #[test]
    fn package_meta_from_json_reads_blank_url_and_scmsync_as_absent() {
        // The XML side filters blank attributes, so a
        // whitespace-only optional string reads as absent in JSON
        // too — not as Some(" ").
        let meta = package_meta_from_json(
            r#"{"name": "foo", "project": "home:alice", "url": " ", "scmsync": " "}"#,
        )
        .unwrap();
        assert!(meta.url.is_none());
        assert!(meta.scmsync.is_none());
    }

    #[test]
    fn project_meta_from_json_defers_a_repository_flag_outside_its_enumeration_to_the_write() {
        // A flag outside the server's enumeration parses: the write judges only changed groups, so a byte-identical file carrying one round-trips instead of failing at parse. The write refusal is pinned by the shared validation's own tests.
        for (json, field, value) in [
            (
                r#"{"name": "home:alice", "repositories": [{"name": "standard", "rebuild": "banana"}]}"#,
                "rebuild",
                "banana",
            ),
            (
                r#"{"name": "home:alice", "repositories": [{"name": "standard", "block": "sometimes"}]}"#,
                "block",
                "sometimes",
            ),
            (
                r#"{"name": "home:alice", "repositories": [{"name": "standard", "linkedbuild": "everywhere"}]}"#,
                "linkedbuild",
                "everywhere",
            ),
        ] {
            let meta = project_meta_from_json(json).unwrap();
            assert_eq!(meta.repositories.len(), 1, "{field}");
            let repository = &meta.repositories[0];
            let actual = match field {
                "rebuild" => repository.rebuild.as_deref(),
                "block" => repository.block.as_deref(),
                "linkedbuild" => repository.linkedbuild.as_deref(),
                _ => unreachable!(),
            };
            assert_eq!(actual, Some(value), "{field}");
        }
    }

    #[test]
    fn project_meta_from_json_defers_an_invalid_repository_to_the_write() {
        // A retained-invalid repository parses: the write judges only changed groups, so a byte-identical file carrying one round-trips instead of failing at parse. The write refusal is pinned by the shared validation's own tests.
        for json in [
            r#"{"name": "home:alice", "repositories": [{"name": "bad name", "arch": ["x86_64"]}]}"#,
            r#"{"name": "home:alice", "repositories": [{"name": "standard", "arch": ["bad arch"]}]}"#,
            r#"{"name": "home:alice", "repositories": [{"name": "standard", "arch": ["x86_64", "X86_64"]}]}"#,
        ] {
            let meta = project_meta_from_json(json).unwrap();
            assert_eq!(meta.repositories.len(), 1, "{json}");
        }
    }

    #[test]
    fn read_project_meta_file_rejects_an_unknown_json_field() {
        // A typo'd field must not silently drop data.
        let path = write_temp_meta_file(r#"{"name": "home:alice", "bogus": "Alice"}"#);
        let err = read_project_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("unknown field \"bogus\""),
            "{}",
            err.context
        );
    }

    #[test]
    fn read_project_meta_file_rejects_json_with_the_wrong_type() {
        let path = write_temp_meta_file(r#"{"name": 42}"#);
        let err = read_project_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("field \"name\" must be a string"),
            "{}",
            err.context
        );
    }

    #[test]
    fn read_package_meta_file_parses_the_typed_json() {
        let path = write_temp_meta_file(
            r#"{"name": "vim", "project": "home:alice", "title": "Vim",
            "description": null, "url": "https://example.org/vim",
            "scmsync": null, "releasename": "vim",
            "devel": {"project": "devel:languages:vim", "package": "vim"},
            "persons": [{"name": "alice", "role": "maintainer", "email": null}],
            "groups": [],
            "build": [{"enabled": false, "repository": "openSUSE_Leap_15.6", "arch": null},
                      {"enabled": true, "repository": null, "arch": "x86_64"}]}"#,
        );
        let meta = read_package_meta_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(meta.name, "vim");
        assert_eq!(meta.project, "home:alice");
        assert_eq!(meta.title.as_deref(), Some("Vim"));
        assert_eq!(meta.url.as_deref(), Some("https://example.org/vim"));
        assert_eq!(meta.releasename.as_deref(), Some("vim"));
        assert_eq!(
            meta.devel,
            Some(("devel:languages:vim".to_string(), "vim".to_string()))
        );
        assert_eq!(meta.persons.len(), 1);
        assert_eq!(meta.persons[0].name, "alice");
        assert_eq!(meta.build.len(), 2);
        assert!(!meta.build[0].enabled);
        assert_eq!(
            meta.build[0].repository.as_deref(),
            Some("openSUSE_Leap_15.6")
        );
        assert_eq!(meta.build[0].arch, None);
        assert!(meta.build[1].enabled);
        assert_eq!(meta.build[1].repository, None);
        assert_eq!(meta.build[1].arch.as_deref(), Some("x86_64"));
        // The emitted JSON parses back to the same meta: a get
        // round-trips into a whole-file set without dropping a field.
        let round_tripped = package_meta_from_json(&package_meta_json(&meta).to_string()).unwrap();
        assert_eq!(round_tripped, meta);
    }

    #[test]
    fn read_package_meta_file_carries_an_ungrantable_json_role() {
        // The read judges shape only: an ungrantable role is carried
        // through, and the write refuses it only when the set
        // actually changes it.
        let path = write_temp_meta_file(
            r#"{"name": "vim", "project": "home:alice",
            "persons": [{"name": "alice", "role": "admin", "email": null}],
            "groups": [], "build": []}"#,
        );
        let meta = read_package_meta_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(meta.persons.len(), 1);
        assert_eq!(meta.persons[0].name, "alice");
        assert_eq!(meta.persons[0].role, "admin");
    }

    #[test]
    fn read_package_meta_file_rejects_a_project_json_document() {
        let path =
            write_temp_meta_file(r#"{"name": "home:alice", "title": "Alice", "repositories": []}"#);
        let err = read_package_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(
            err.context,
            format!(
                "cannot parse meta file {}: the file holds project meta, not package meta",
                path.display()
            )
        );
    }

    #[test]
    fn read_package_meta_file_rejects_an_invalid_json_role_name() {
        let path = write_temp_meta_file(
            r#"{"name": "vim", "project": "home:alice",
            "persons": [{"name": "a/b", "role": "maintainer", "email": null}],
            "groups": [], "build": []}"#,
        );
        let err = read_package_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert!(
            err.context.contains("invalid OBS person name"),
            "{}",
            err.context
        );
    }

    #[test]
    fn read_package_meta_file_accepts_a_server_login_person() {
        let path = write_temp_meta_file(
            r#"{"name": "vim", "project": "home:alice",
            "persons": [{"name": "a b", "role": "maintainer", "email": null}],
            "groups": [], "build": []}"#,
        );
        let meta = read_package_meta_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(meta.persons.len(), 1);
        assert_eq!(meta.persons[0].name, "a b");
    }

    #[test]
    fn read_package_meta_file_rejects_an_invalid_json_group_name() {
        let path = write_temp_meta_file(
            r#"{"name": "vim", "project": "home:alice",
            "persons": [], "groups": [{"name": "a b", "role": "maintainer", "email": null}],
            "build": []}"#,
        );
        let err = read_package_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert!(
            err.context.contains("invalid OBS group name"),
            "{}",
            err.context
        );
    }

    #[test]
    fn read_package_meta_file_rejects_a_non_null_json_role_email() {
        // OBS meta never persists a role email, so a JSON file
        // carrying one is not a faithful typed-meta document.
        let path = write_temp_meta_file(
            r#"{"name": "vim", "project": "home:alice",
            "persons": [{"name": "alice", "role": "maintainer", "email": "alice@example.com"}],
            "groups": [], "build": []}"#,
        );
        let err = read_package_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert!(err.context.contains("never persisted"), "{}", err.context);
    }

    #[test]
    fn read_package_meta_file_rejects_a_blank_json_role_email() {
        // A blank email is a misspelling of absent: it takes the "must not be blank" path.
        let path = write_temp_meta_file(
            r#"{"name": "vim", "project": "home:alice",
            "persons": [{"name": "alice", "role": "maintainer", "email": " "}],
            "groups": [], "build": []}"#,
        );
        let err = read_package_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert!(err.context.contains("must not be blank"), "{}", err.context);
        // An NBSP-only email is blank under the attribute rule too.
        let path = write_temp_meta_file(
            r#"{"name": "vim", "project": "home:alice",
            "persons": [{"name": "alice", "role": "maintainer", "email": "\u00a0"}],
            "groups": [], "build": []}"#,
        );
        let err = read_package_meta_file(&path).unwrap_err();
        let _ = std::fs::remove_file(&path);
        assert!(err.context.contains("must not be blank"), "{}", err.context);
    }

    #[test]
    fn read_package_meta_file_rejects_a_blank_json_build_flag_scope() {
        // A blank scope is a misspelling of absent, refused with the attribute rule like a blank XML attribute: without this a scoped flag would read as a global one.
        for scope in [
            r#"{"enabled": false, "repository": "", "arch": null}"#,
            r#"{"enabled": false, "repository": null, "arch": " "}"#,
            r#"{"enabled": false, "repository": "\u00a0", "arch": null}"#,
        ] {
            let path = write_temp_meta_file(&format!(
                r#"{{"name": "vim", "project": "home:alice",
                "persons": [], "groups": [],
                "build": [{scope}]}}"#
            ));
            let err = read_package_meta_file(&path).unwrap_err();
            let _ = std::fs::remove_file(&path);
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.context.contains("must not be blank"), "{}", err.context);
        }
    }

    #[test]
    fn read_package_meta_file_defers_an_invalid_json_build_flag_scope_to_the_write() {
        // A non-blank scope that names no repository or architecture parses: the write validates only changed flags. The write refusal is pinned by `set_package_meta_refuses_an_invalid_changed_build_flag`.
        for (scope, repository, arch) in [
            (
                r#"{"enabled": false, "repository": "foo bar", "arch": null}"#,
                Some("foo bar"),
                None,
            ),
            (
                r#"{"enabled": false, "repository": null, "arch": "\u200b"}"#,
                None,
                Some("\u{200b}"),
            ),
        ] {
            let path = write_temp_meta_file(&format!(
                r#"{{"name": "vim", "project": "home:alice",
                "persons": [], "groups": [],
                "build": [{scope}]}}"#
            ));
            let meta = read_package_meta_file(&path).unwrap();
            let _ = std::fs::remove_file(&path);
            assert_eq!(meta.build.len(), 1);
            assert_eq!(meta.build[0].repository.as_deref(), repository);
            assert_eq!(meta.build[0].arch.as_deref(), arch);
        }
    }

    #[test]
    fn set_project_meta_result_sanitizes_a_stored_credentialed_url() {
        // Same stored-value case as `meta set`: validation refuses a
        // new credentialed --url/--scmsync, but the merged meta can
        // still carry one the server stored before that refusal, so
        // the result redacts it at the render boundary.
        let mut meta = sample_project_meta();
        meta.url = Some("https://user:MARKER@example.com/foo".to_string());
        meta.scmsync = Some("https://user:MARKER@github.com/openSUSE/foo#main".to_string());
        let CommandOutput { payload, text, .. } = set_project_meta_result(
            &meta,
            &["description: New description".to_string()],
            false,
            None,
            None,
        );
        assert!(!payload.to_string().contains("MARKER"), "{payload}");
        assert_eq!(payload["url"], "https://example.com/foo");
        assert_eq!(payload["scmsync"], "https://github.com/openSUSE/foo#main");
        assert!(!text.contains("MARKER"), "{text}");
    }

    #[test]
    fn set_package_meta_result_sanitizes_a_stored_credentialed_url() {
        let mut meta = empty_package_meta("home:alice", "foo");
        meta.url = Some("https://user:MARKER@example.com/foo".to_string());
        meta.scmsync = Some("https://user:MARKER@github.com/openSUSE/foo#main".to_string());
        let CommandOutput { payload, text, .. } = set_package_meta_result(
            &meta,
            &["description: New description".to_string()],
            DevelGuardBypass::from_flag(false),
            false,
            None,
            None,
        );
        assert!(!payload.to_string().contains("MARKER"), "{payload}");
        assert_eq!(payload["url"], "https://example.com/foo");
        assert_eq!(payload["scmsync"], "https://github.com/openSUSE/foo#main");
        assert!(!text.contains("MARKER"), "{text}");
    }

    #[test]
    fn set_project_meta_result_names_the_file_in_the_result_line() {
        let meta = sample_project_meta();
        let CommandOutput { text, .. } = set_project_meta_result(
            &meta,
            &["from-file: meta.xml".to_string()],
            true,
            None,
            None,
        );
        assert!(
            text.contains(
                "dry-run: would set project meta of openSUSE:Factory (from-file: meta.xml)"
            )
        );
    }

    #[test]
    fn set_project_meta_result_names_the_skip_when_the_plan_is_a_pure_skip() {
        let meta = sample_project_meta();
        let plan = Some(vec![
            "[dry-run] would skip: project meta of openSUSE:Factory already matches".to_string(),
        ]);
        let CommandOutput { text, .. } = set_project_meta_result(
            &meta,
            &["title: Factory".to_string()],
            true,
            plan.clone(),
            plan,
        );
        assert!(
            text.contains("dry-run: would skip: project meta of openSUSE:Factory already matches"),
            "text: {text}"
        );
        assert!(!text.contains("would set project meta"), "text: {text}");
    }

    #[test]
    fn set_project_meta_result_names_the_set_when_a_person_grant_would_happen() {
        // The mixed plan: the meta write is a skip, but a person
        // grant would happen. The meta-slice skip is gated on a
        // would-do-free full plan, so the headline stays a
        // would-set — like the person-only would-do case — while
        // the payload still carries the full plan.
        let meta = sample_project_meta();
        let plan = Some(vec![
            "[dry-run] would skip: project meta of openSUSE:Factory already matches".to_string(),
            "[dry-run] would: add maintainer role for person bob on project openSUSE:Factory"
                .to_string(),
        ]);
        let meta_plan = Some(vec![
            "[dry-run] would skip: project meta of openSUSE:Factory already matches".to_string(),
        ]);
        let CommandOutput { payload, text, .. } = set_project_meta_result(
            &meta,
            &["title: Factory".to_string()],
            true,
            plan,
            meta_plan,
        );
        assert!(
            text.contains("dry-run: would set project meta of openSUSE:Factory (title: Factory)"),
            "text: {text}"
        );
        // The plan lines still carry the meta skip — only the
        // headline must not be the skip.
        assert!(
            !text.contains("\ndry-run: would skip: project meta of openSUSE:Factory"),
            "text: {text}"
        );
        assert_eq!(
            payload["plan"][1],
            "[dry-run] would: add maintainer role for person bob on project openSUSE:Factory"
        );
    }

    #[test]
    fn set_project_meta_result_names_the_skip_for_a_person_only_pure_skip() {
        // Person-only: no meta write ran, so the meta slice is
        // empty — the headline reads the person operations' own
        // outcome from the full plan instead of a would-set.
        let meta = sample_project_meta();
        let plan = Some(vec![
            "[dry-run] would skip: maintainer role for person alice already present on project openSUSE:Factory"
                .to_string(),
        ]);
        let CommandOutput { text, .. } = set_project_meta_result(
            &meta,
            &["add-person: alice:maintainer".to_string()],
            true,
            plan,
            Some(vec![]),
        );
        assert!(
            text.contains(
                "dry-run: would skip: maintainer role for person alice already present on project openSUSE:Factory"
            ),
            "text: {text}"
        );
        assert!(!text.contains("would set project meta"), "text: {text}");
    }

    #[test]
    fn set_project_meta_result_names_the_set_for_a_person_only_grant_that_would_happen() {
        // Person-only with a grant that would happen: the full plan
        // carries a would-do line, so the headline stays a would-set.
        let meta = sample_project_meta();
        let plan = Some(vec![
            "[dry-run] would: add maintainer role for person bob on project openSUSE:Factory"
                .to_string(),
        ]);
        let CommandOutput { text, .. } = set_project_meta_result(
            &meta,
            &["add-person: bob:maintainer".to_string()],
            true,
            plan,
            Some(vec![]),
        );
        assert!(
            text.contains(
                "dry-run: would set project meta of openSUSE:Factory (add-person: bob:maintainer)"
            ),
            "text: {text}"
        );
    }

    #[test]
    fn set_package_meta_result_names_the_file_in_the_result_line() {
        let meta = PackageMeta {
            name: "vim".to_string(),
            project: "P".to_string(),
            title: Some("Vim".to_string()),
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel: None,
            persons: vec![],
            groups: vec![],
            build: vec![],
        };
        let CommandOutput { text, .. } = set_package_meta_result(
            &meta,
            &["from-file: meta.xml".to_string()],
            DevelGuardBypass::Enforce,
            false,
            None,
            None,
        );
        assert!(text.contains("set package meta of P/vim (from-file: meta.xml)"));
    }

    #[test]
    fn plan_project_removals_dedupes_a_repeated_login() {
        let mut meta = sample_project_meta();
        meta.persons.push(NamedRole {
            name: "bob".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        });
        assert_eq!(
            plan_project_removals(
                "openSUSE:Factory",
                &meta,
                &["alice".to_string(), "alice".to_string()],
                &[]
            )
            .unwrap(),
            vec![("alice".to_string(), vec!["maintainer".to_string()])]
        );
    }

    #[test]
    fn plan_project_removals_allows_a_handover_in_one_call() {
        let meta = sample_project_meta();
        // alice is the only maintainer, but bob is granted the
        // maintainer role in the same call: the end state keeps one.
        let adds = vec![RoleGrant::person("bob", "maintainer")];
        assert_eq!(
            plan_project_removals("openSUSE:Factory", &meta, &["alice".to_string()], &adds)
                .unwrap(),
            vec![("alice".to_string(), vec!["maintainer".to_string()])]
        );
    }

    #[test]
    fn plan_project_removals_refuses_when_every_maintainer_leaves() {
        let mut meta = sample_project_meta();
        meta.persons.push(NamedRole {
            name: "bob".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        });
        // Removing both maintainers leaves none, even though each
        // removal alone looks fine against the current meta.
        assert!(
            plan_project_removals(
                "openSUSE:Factory",
                &meta,
                &["alice".to_string(), "bob".to_string()],
                &[]
            )
            .is_err()
        );
        // A maintainer grant to a person being removed does not cure
        // it: the removal runs before that grant could apply.
        let adds = vec![RoleGrant::person("alice", "maintainer")];
        assert!(
            plan_project_removals(
                "openSUSE:Factory",
                &meta,
                &["alice".to_string(), "bob".to_string()],
                &adds
            )
            .is_err()
        );
    }

    #[test]
    fn plan_project_removals_refuses_a_sole_maintainer_moving_to_another_role() {
        let meta = sample_project_meta();
        // alice is the only maintainer: removing her to grant her a
        // reviewer role instead would leave no maintainer.
        let adds = vec![RoleGrant::person("alice", "reviewer")];
        assert!(
            plan_project_removals("openSUSE:Factory", &meta, &["alice".to_string()], &adds)
                .is_err()
        );
    }

    #[test]
    fn plan_project_removals_refuses_a_sole_maintainer_regranting_themselves() {
        let meta = sample_project_meta();
        // alice is the only maintainer: granting the maintainer role
        // back to herself in the same call does not keep one — the
        // removal runs before that grant could apply — so the
        // refusal stands, and names the cure.
        let adds = vec![RoleGrant::person("alice", "maintainer")];
        let err = plan_project_removals("openSUSE:Factory", &meta, &["alice".to_string()], &adds)
            .unwrap_err();
        assert!(err.context.contains("someone who is not being removed"));
    }

    #[test]
    fn plan_package_removals_dedupes_a_repeated_login() {
        let meta = PackageMeta {
            name: "vim".to_string(),
            project: "P".to_string(),
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel: None,
            persons: vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            groups: vec![],
            build: vec![],
        };
        assert_eq!(
            plan_package_removals(
                "P",
                "vim",
                &meta,
                &["alice".to_string(), "alice".to_string()]
            )
            .unwrap(),
            vec![("alice".to_string(), vec!["maintainer".to_string()])]
        );
    }

    #[test]
    fn parse_set_project_meta_person_flags() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "set-project-meta",
            "P",
            "--add-person",
            "alice:maintainer",
            "--remove-person",
            "bob",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::SetProjectMeta {
                add_person,
                remove_person,
                ..
            } if add_person == vec!["alice:maintainer".to_string()]
                && remove_person == vec!["bob".to_string()]
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "set-package-meta",
            "P",
            "K",
            "--add-person",
            "alice:bugowner",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::SetPackageMeta {
                add_person,
                remove_person,
                ..
            } if add_person == vec!["alice:bugowner".to_string()] && remove_person.is_empty()
        ));
    }

    #[test]
    fn apply_project_person_changes_plans_a_re_add_after_a_removal_in_dry_run() {
        // A grant restoring a role the same call removes plans a
        // would-do: the add reads the post-removal state, not the
        // stale read that still shows the role.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/P/_meta",
            "<project name=\"P\"><person userid=\"alice\" role=\"maintainer\"/></project>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let flags = ProjectMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            devel_project: None,
            kind: None,
            add_person: vec![RoleGrant::person("alice", "maintainer")],
            remove_person: vec!["alice".to_string()],
        };
        let removals = vec![("alice".to_string(), vec!["maintainer".to_string()])];
        let dry_run = DryRun::new(true);
        assert!(apply_project_person_changes(&client, "P", &removals, &flags, &dry_run).is_ok());
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: remove maintainer role for person alice from project P"
                    .to_string(),
                "[dry-run] would: add maintainer role for person alice on project P".to_string(),
            ]
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn apply_package_person_changes_plans_a_re_add_after_a_removal_in_dry_run() {
        // A grant restoring a role the same call removes plans a
        // would-do: the add reads the post-removal state, not the
        // stale read that still shows the role.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/P/vim/_meta",
            "<package name=\"vim\" project=\"P\"><person userid=\"alice\" role=\"maintainer\"/></package>",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let flags = PackageMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel_project: None,
            devel_package: None,
            add_person: vec![RoleGrant::person("alice", "maintainer")],
            remove_person: vec!["alice".to_string()],
        };
        let removals = vec![("alice".to_string(), vec!["maintainer".to_string()])];
        let dry_run = DryRun::new(true);
        assert!(
            apply_package_person_changes(
                &client,
                "P",
                "vim",
                &removals,
                &flags,
                &dry_run,
                DevelGuardBypass::Enforce,
            )
            .is_ok()
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would: remove maintainer role for person alice from package P/vim"
                    .to_string(),
                "[dry-run] would: add maintainer role for person alice on package P/vim"
                    .to_string(),
            ]
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn apply_project_person_changes_keeps_a_re_added_role_when_a_second_grant_follows() {
        // Live, each grant re-reads after the removals were
        // written, so the second grant must not strip a role the
        // first grant just re-added: the removed filter runs in
        // dry-run plans only. Each snapshot appears twice: the
        // write's guard re-read sees the same meta.
        let http = FakeHttp::new().with_get_sequence(
            "https://api.opensuse.org/source/P/_meta",
            &[
                "<project name=\"P\"><person userid=\"alice\" role=\"bugowner\"/><person userid=\"bob\" role=\"maintainer\"/></project>",
                "<project name=\"P\"><person userid=\"alice\" role=\"bugowner\"/><person userid=\"bob\" role=\"maintainer\"/></project>",
                "<project name=\"P\"><person userid=\"bob\" role=\"maintainer\"/></project>",
                "<project name=\"P\"><person userid=\"bob\" role=\"maintainer\"/></project>",
                "<project name=\"P\"><person userid=\"alice\" role=\"bugowner\"/><person userid=\"bob\" role=\"maintainer\"/></project>",
                "<project name=\"P\"><person userid=\"alice\" role=\"bugowner\"/><person userid=\"bob\" role=\"maintainer\"/></project>",
            ],
        )
        .with_put(
            "https://api.opensuse.org/source/P/_meta",
            "<status code=\"ok\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let flags = ProjectMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            devel_project: None,
            kind: None,
            add_person: vec![
                RoleGrant::person("alice", "bugowner"),
                RoleGrant::person("alice", "reviewer"),
            ],
            remove_person: vec!["alice".to_string()],
        };
        let removals = vec![("alice".to_string(), vec!["bugowner".to_string()])];
        let dry_run = DryRun::new(false);
        assert!(apply_project_person_changes(&client, "P", &removals, &flags, &dry_run).is_ok());
        let puts = http.put_calls();
        assert_eq!(puts.len(), 3);
        // The second grant's write still carries the re-added bugowner.
        assert!(puts[2].1.contains("userid=\"alice\" role=\"bugowner\""));
        assert!(puts[2].1.contains("userid=\"alice\" role=\"reviewer\""));
    }

    #[test]
    fn apply_package_person_changes_keeps_a_re_added_role_when_a_second_grant_follows() {
        // Same terms as the project twin: live, the second grant
        // re-reads after the first grant's write, so the removed
        // filter must not strip the re-added role. Each snapshot
        // appears twice for the guard re-read.
        let http = FakeHttp::new().with_get_sequence(
            "https://api.opensuse.org/source/P/vim/_meta",
            &[
                "<package name=\"vim\" project=\"P\"><person userid=\"alice\" role=\"bugowner\"/><person userid=\"bob\" role=\"maintainer\"/></package>",
                "<package name=\"vim\" project=\"P\"><person userid=\"alice\" role=\"bugowner\"/><person userid=\"bob\" role=\"maintainer\"/></package>",
                "<package name=\"vim\" project=\"P\"><person userid=\"bob\" role=\"maintainer\"/></package>",
                "<package name=\"vim\" project=\"P\"><person userid=\"bob\" role=\"maintainer\"/></package>",
                "<package name=\"vim\" project=\"P\"><person userid=\"alice\" role=\"bugowner\"/><person userid=\"bob\" role=\"maintainer\"/></package>",
                "<package name=\"vim\" project=\"P\"><person userid=\"alice\" role=\"bugowner\"/><person userid=\"bob\" role=\"maintainer\"/></package>",
            ],
        )
        .with_put(
            "https://api.opensuse.org/source/P/vim/_meta",
            "<status code=\"ok\" />",
        );
        let client = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let flags = PackageMetaFlags {
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel_project: None,
            devel_package: None,
            add_person: vec![
                RoleGrant::person("alice", "bugowner"),
                RoleGrant::person("alice", "reviewer"),
            ],
            remove_person: vec!["alice".to_string()],
        };
        let removals = vec![("alice".to_string(), vec!["bugowner".to_string()])];
        let dry_run = DryRun::new(false);
        assert!(
            apply_package_person_changes(
                &client,
                "P",
                "vim",
                &removals,
                &flags,
                &dry_run,
                DevelGuardBypass::Enforce,
            )
            .is_ok()
        );
        let puts = http.put_calls();
        assert_eq!(puts.len(), 3);
        assert!(puts[2].1.contains("userid=\"alice\" role=\"bugowner\""));
        assert!(puts[2].1.contains("userid=\"alice\" role=\"reviewer\""));
    }

    #[test]
    fn set_project_meta_result_carries_meta_and_fields_in_both_formats() {
        let meta = sample_project_meta();
        let fields = vec!["title: Factory".to_string()];
        let CommandOutput { payload, text, .. } =
            set_project_meta_result(&meta, &fields, true, None, None);
        assert_eq!(payload["name"], "openSUSE:Factory");
        assert_eq!(payload["title"], "Factory");
        assert_eq!(payload["dry_run"], true);
        // The dry-run payload drops null and empty-array keys.
        assert!(payload.get("scmsync").is_none());
        assert!(payload.get("devel").is_none());
        assert!(payload.get("groups").is_none());
        let CommandOutput {
            payload,
            text: live_text,
            ..
        } = set_project_meta_result(&meta, &fields, false, None, None);
        assert_eq!(payload["scmsync"], serde_json::Value::Null);
        assert_eq!(payload["groups"], json!([]));
        assert_eq!(
            live_text,
            "project: openSUSE:Factory\ndry_run: false\nset project meta of openSUSE:Factory (title: Factory)"
        );
        assert_eq!(
            text,
            "project: openSUSE:Factory\ndry_run: true\ndry-run: would set project meta of openSUSE:Factory (title: Factory)"
        );
    }

    #[test]
    fn set_project_meta_result_retains_kind_in_the_dry_run_payload_when_the_flag_was_passed() {
        // An explicit --kind standard reads as null, and the
        // dry-run payload must carry it like the live payload —
        // the null-drop must not hide a field the user set.
        let meta = sample_project_meta();
        assert_eq!(meta.kind, None);
        let fields = vec!["kind: standard".to_string()];
        let CommandOutput { payload, .. } =
            set_project_meta_result(&meta, &fields, true, None, None);
        assert_eq!(payload["kind"], serde_json::Value::Null);
        let CommandOutput { payload, .. } =
            set_project_meta_result(&meta, &fields, false, None, None);
        assert_eq!(payload["kind"], serde_json::Value::Null);
        // Without the flag, the dry-run payload still drops the key.
        let fields = vec!["title: Factory".to_string()];
        let CommandOutput { payload, .. } =
            set_project_meta_result(&meta, &fields, true, None, None);
        assert!(payload.get("kind").is_none());
    }

    #[test]
    fn set_package_meta_result_carries_meta_and_fields_in_both_formats() {
        let meta = PackageMeta {
            name: "vim".to_string(),
            project: "openSUSE:Factory".to_string(),
            title: Some("Vi Improved".to_string()),
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel: None,
            persons: vec![],
            groups: vec![],
            build: vec![],
        };
        let fields = vec!["title: Vi Improved".to_string()];
        let CommandOutput { payload, text, .. } =
            set_package_meta_result(&meta, &fields, DevelGuardBypass::Enforce, true, None, None);
        assert_eq!(payload["project"], "openSUSE:Factory");
        assert_eq!(payload["name"], "vim");
        assert_eq!(payload["title"], "Vi Improved");
        assert_eq!(payload["bypass_devel_guard"], false);
        assert_eq!(payload["dry_run"], true);
        // The dry-run payload drops null and empty-array keys.
        assert!(payload.get("scmsync").is_none());
        assert!(payload.get("devel").is_none());
        assert!(payload.get("groups").is_none());
        assert_eq!(
            text,
            "project: openSUSE:Factory package: vim\ndry_run: true\ndry-run: would set package meta of openSUSE:Factory/vim (title: Vi Improved)"
        );
        let CommandOutput {
            payload,
            text: live_text,
            ..
        } = set_package_meta_result(&meta, &fields, DevelGuardBypass::Enforce, false, None, None);
        assert_eq!(payload["bypass_devel_guard"], false);
        assert_eq!(payload["dry_run"], false);
        assert_eq!(payload["scmsync"], serde_json::Value::Null);
        assert_eq!(payload["groups"], json!([]));
        assert_eq!(
            live_text,
            "project: openSUSE:Factory package: vim\ndry_run: false\nset package meta of openSUSE:Factory/vim (title: Vi Improved)"
        );
        let CommandOutput {
            payload,
            text: bypass_text,
            ..
        } = set_package_meta_result(&meta, &fields, DevelGuardBypass::Bypass, false, None, None);
        assert_eq!(payload["bypass_devel_guard"], true);
        assert_eq!(
            bypass_text,
            "project: openSUSE:Factory package: vim\ndry_run: false\nset package meta of openSUSE:Factory/vim (title: Vi Improved) (bypass-devel-guard)"
        );
        let CommandOutput {
            payload,
            text: bypass_dry_text,
            ..
        } = set_package_meta_result(&meta, &fields, DevelGuardBypass::Bypass, true, None, None);
        assert_eq!(payload["bypass_devel_guard"], true);
        assert_eq!(
            bypass_dry_text,
            "project: openSUSE:Factory package: vim\ndry_run: true\ndry-run: would set package meta of openSUSE:Factory/vim (title: Vi Improved) (bypass-devel-guard)"
        );
    }

    #[test]
    fn set_package_meta_result_names_the_skip_when_the_plan_is_a_pure_skip() {
        let meta = PackageMeta {
            name: "vim".to_string(),
            project: "P".to_string(),
            title: Some("Vim".to_string()),
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel: None,
            persons: vec![],
            groups: vec![],
            build: vec![],
        };
        let plan = Some(vec![
            "[dry-run] would skip: package meta of P/vim already matches".to_string(),
        ]);
        let CommandOutput { text, .. } = set_package_meta_result(
            &meta,
            &["title: Vim".to_string()],
            DevelGuardBypass::Enforce,
            true,
            plan.clone(),
            plan,
        );
        assert!(
            text.contains("dry-run: would skip: package meta of P/vim already matches"),
            "text: {text}"
        );
        assert!(!text.contains("would set package meta"), "text: {text}");
    }

    #[test]
    fn set_package_meta_result_names_the_set_when_a_person_grant_would_happen() {
        // The mixed plan on the package arm: the meta write is a
        // skip, but a person grant would happen. The meta-slice skip
        // is gated on a would-do-free full plan, so the headline
        // stays a would-set, while the payload still carries the
        // full plan.
        let meta = PackageMeta {
            name: "vim".to_string(),
            project: "P".to_string(),
            title: Some("Vim".to_string()),
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel: None,
            persons: vec![],
            groups: vec![],
            build: vec![],
        };
        let plan = Some(vec![
            "[dry-run] would skip: package meta of P/vim already matches".to_string(),
            "[dry-run] would: add maintainer role for person bob on package P/vim".to_string(),
        ]);
        let meta_plan = Some(vec![
            "[dry-run] would skip: package meta of P/vim already matches".to_string(),
        ]);
        let CommandOutput { payload, text, .. } = set_package_meta_result(
            &meta,
            &["title: Vim".to_string()],
            DevelGuardBypass::Enforce,
            true,
            plan,
            meta_plan,
        );
        assert!(
            text.contains("dry-run: would set package meta of P/vim (title: Vim)"),
            "text: {text}"
        );
        // The plan lines still carry the meta skip — only the
        // headline must not be the skip.
        assert!(
            !text.contains("\ndry-run: would skip: package meta of P/vim"),
            "text: {text}"
        );
        assert_eq!(
            payload["plan"][1],
            "[dry-run] would: add maintainer role for person bob on package P/vim"
        );
    }

    #[test]
    fn set_package_meta_result_names_the_skip_for_a_person_only_pure_skip() {
        // Person-only: no meta write ran, so the meta slice is
        // empty — the headline reads the person operations' own
        // outcome from the full plan instead of a would-set.
        let meta = PackageMeta {
            name: "vim".to_string(),
            project: "P".to_string(),
            title: Some("Vim".to_string()),
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel: None,
            persons: vec![],
            groups: vec![],
            build: vec![],
        };
        let plan = Some(vec![
            "[dry-run] would skip: maintainer role for person alice already present on package P/vim"
                .to_string(),
        ]);
        let CommandOutput { text, .. } = set_package_meta_result(
            &meta,
            &["add-person: alice:maintainer".to_string()],
            DevelGuardBypass::Enforce,
            true,
            plan,
            Some(vec![]),
        );
        assert!(
            text.contains(
                "dry-run: would skip: maintainer role for person alice already present on package P/vim"
            ),
            "text: {text}"
        );
        assert!(!text.contains("would set package meta"), "text: {text}");
    }

    #[test]
    fn update_package_meta_from_spec_result_states_the_update_in_both_formats() {
        let CommandOutput { payload, text, .. } = update_package_meta_from_spec_result(
            "P",
            "vim",
            &Some("vim.spec".to_string()),
            DevelGuardBypass::Enforce,
            true,
            None,
        );
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["package"], "vim");
        assert_eq!(payload["spec"], "vim.spec");
        assert_eq!(payload["bypass_devel_guard"], false);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(
            text,
            "project: P package: vim\ndry_run: true\ndry-run: would update package meta of P/vim from spec vim.spec"
        );
        let CommandOutput {
            payload,
            text: live_text,
            ..
        } = update_package_meta_from_spec_result(
            "P",
            "vim",
            &None,
            DevelGuardBypass::Enforce,
            false,
            None,
        );
        assert_eq!(payload["bypass_devel_guard"], false);
        assert_eq!(payload["dry_run"], false);
        assert_eq!(payload["spec"], serde_json::Value::Null);
        assert_eq!(
            live_text,
            "project: P package: vim\ndry_run: false\nupdated package meta of P/vim from the spec file"
        );
        let CommandOutput {
            payload,
            text: bypass_text,
            ..
        } = update_package_meta_from_spec_result(
            "P",
            "vim",
            &None,
            DevelGuardBypass::Bypass,
            false,
            None,
        );
        assert_eq!(payload["bypass_devel_guard"], true);
        assert_eq!(
            bypass_text,
            "project: P package: vim\ndry_run: false\nupdated package meta of P/vim from the spec file (bypass-devel-guard)"
        );
        let CommandOutput {
            payload,
            text: bypass_dry_text,
            ..
        } = update_package_meta_from_spec_result(
            "P",
            "vim",
            &Some("vim.spec".to_string()),
            DevelGuardBypass::Bypass,
            true,
            None,
        );
        assert_eq!(payload["bypass_devel_guard"], true);
        assert_eq!(
            bypass_dry_text,
            "project: P package: vim\ndry_run: true\ndry-run: would update package meta of P/vim from spec vim.spec (bypass-devel-guard)"
        );
    }

    #[test]
    fn update_package_meta_from_spec_result_names_the_skip_when_the_plan_is_a_pure_skip() {
        let plan = Some(vec![
            "[dry-run] would skip: package meta of P/vim already matches the spec".to_string(),
        ]);
        let CommandOutput { text, .. } = update_package_meta_from_spec_result(
            "P",
            "vim",
            &Some("vim.spec".to_string()),
            DevelGuardBypass::Enforce,
            true,
            plan,
        );
        assert!(
            text.contains("dry-run: would skip: package meta of P/vim already matches the spec"),
            "text: {text}"
        );
        assert!(!text.contains("would update package meta"), "text: {text}");
    }

    #[test]
    fn delete_package_result_carries_force_in_both_formats() {
        let CommandOutput { payload, text, .. } = delete_package_result(
            "P",
            "K",
            &DeletePackageOptions {
                force: true,
                message: Some("cleanup".to_string()),
            },
            DevelGuardBypass::Bypass,
            false,
            None,
        );
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["package"], "K");
        assert_eq!(payload["force"], true);
        assert_eq!(payload["bypass_devel_guard"], true);
        assert_eq!(payload["message"], "cleanup");
        assert_eq!(payload["dry_run"], false);
        assert!(!text.contains("cleanup"));
        assert_eq!(
            text,
            "project: P package: K\ndry_run: false\ndeleted package K from project P (force, bypass-devel-guard)"
        );
        let CommandOutput { payload, text, .. } = delete_package_result(
            "P",
            "K",
            &DeletePackageOptions::default(),
            DevelGuardBypass::Enforce,
            true,
            Some(vec!["[dry-run] would: delete package P/K".to_string()]),
        );
        assert_eq!(payload["force"], false);
        assert_eq!(payload["bypass_devel_guard"], false);
        assert_eq!(payload["message"], Value::Null);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(payload["plan"][0], "[dry-run] would: delete package P/K");
        assert_eq!(
            text,
            "project: P package: K\ndry_run: true\ndry-run: would delete package K from project P\n[dry-run] would: delete package P/K"
        );
    }

    #[test]
    fn delete_project_parses_options() {
        let parsed = parse(&["geectl", "remote", "delete-project", "P"]);
        assert!(matches!(
            parsed,
            RemoteCommand::DeleteProject {
                recursive: false,
                force: false,
                comment: None,
                ..
            }
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "delete-project",
            "P",
            "--recursive",
            "--force",
            "--comment",
            "cleanup",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::DeleteProject {
                recursive: true,
                force: true,
                comment: Some(comment),
                ..
            } if comment == "cleanup"
        ));
    }

    #[test]
    fn delete_project_result_carries_options_in_both_formats() {
        let CommandOutput { payload, text, .. } = delete_project_result(
            "P",
            &DeleteProjectOptions {
                recursive: true,
                force: true,
                comment: Some("cleanup".to_string()),
            },
            false,
            None,
        );
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["recursive"], true);
        assert_eq!(payload["force"], true);
        assert_eq!(payload["comment"], "cleanup");
        assert_eq!(payload["dry_run"], false);
        assert!(!text.contains("cleanup"));
        assert_eq!(
            text,
            "project: P\ndry_run: false\ndeleted project P (recursive, force)"
        );
        let CommandOutput { payload, text, .. } = delete_project_result(
            "P",
            &DeleteProjectOptions::default(),
            true,
            Some(vec!["[dry-run] would: delete project P".to_string()]),
        );
        assert_eq!(payload["recursive"], false);
        assert_eq!(payload["force"], false);
        assert_eq!(payload["comment"], Value::Null);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(payload["plan"][0], "[dry-run] would: delete project P");
        assert_eq!(
            text,
            "project: P\ndry_run: true\ndry-run: would delete project P\n[dry-run] would: delete project P"
        );
    }

    #[test]
    fn undelete_package_parses_positionals() {
        assert!(matches!(
            parse(&["geectl", "remote", "undelete-package", "P", "K"]),
            RemoteCommand::UndeletePackage { force: false, .. }
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "undelete-package", "P", "K", "--force"]),
            RemoteCommand::UndeletePackage { force: true, .. }
        ));
    }

    #[test]
    fn undelete_package_result_carries_coordinates_in_both_formats() {
        let CommandOutput { payload, text, .. } =
            undelete_package_result("P", "K", DevelGuardBypass::Enforce, false, None);
        assert_eq!(payload["bypass_devel_guard"], false);
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["package"], "K");
        assert_eq!(payload["dry_run"], false);
        assert_eq!(
            text,
            "project: P package: K\ndry_run: false\nrestored deleted package K in project P"
        );
        let CommandOutput { payload, text, .. } = undelete_package_result(
            "P",
            "K",
            DevelGuardBypass::Bypass,
            true,
            Some(vec![
                "[dry-run] would: restore deleted package P/K".to_string(),
            ]),
        );
        assert_eq!(payload["bypass_devel_guard"], true);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(
            payload["plan"][0],
            "[dry-run] would: restore deleted package P/K"
        );
        assert_eq!(
            text,
            "project: P package: K\ndry_run: true\ndry-run: would restore deleted package K in project P (bypass-devel-guard)\n[dry-run] would: restore deleted package P/K"
        );
    }

    #[test]
    fn undelete_project_parses_positional() {
        assert!(matches!(
            parse(&["geectl", "remote", "undelete-project", "P"]),
            RemoteCommand::UndeleteProject { .. }
        ));
    }

    #[test]
    fn undelete_project_result_carries_project_in_both_formats() {
        let CommandOutput { payload, text, .. } = undelete_project_result("P", false, None);
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["dry_run"], false);
        assert_eq!(
            text,
            "project: P\ndry_run: false\nrestored deleted project P"
        );
        let CommandOutput { payload, text, .. } = undelete_project_result(
            "P",
            true,
            Some(vec![
                "[dry-run] would: restore deleted project P".to_string(),
            ]),
        );
        assert_eq!(payload["dry_run"], true);
        assert_eq!(
            payload["plan"][0],
            "[dry-run] would: restore deleted project P"
        );
        assert_eq!(
            text,
            "project: P\ndry_run: true\ndry-run: would restore deleted project P\n[dry-run] would: restore deleted project P"
        );
    }

    #[test]
    fn aggregate_package_parses_source_target_and_options() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "aggregate-package",
            "SP",
            "SK",
            "TP",
            "TK",
            "--repository-map",
            "standard=standard",
            "--repository-map",
            "ports=ports",
            "--no-sources",
            "--disable-publish",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::AggregatePackage {
                repository_map,
                no_sources: true,
                disable_publish: true,
                ..
            } if repository_map == vec!["standard=standard", "ports=ports"]
        ));
        assert!(matches!(
            parse(&["geectl", "remote", "aggregate-package", "SP", "SK", "TP", "TK"]),
            RemoteCommand::AggregatePackage {
                repository_map,
                no_sources: false,
                disable_publish: false,
                ..
            } if repository_map.is_empty()
        ));
    }

    #[test]
    fn aggregate_package_parses_force() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "aggregate-package",
            "SP",
            "SK",
            "TP",
            "TK",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::AggregatePackage { force: false, .. }
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "aggregate-package",
            "SP",
            "SK",
            "TP",
            "TK",
            "--force",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::AggregatePackage { force: true, .. }
        ));
    }

    #[test]
    fn repository_map_splits_on_the_first_equals() {
        assert_eq!(
            parse_repository_map(&["standard=standard".to_string()]).unwrap(),
            vec![("standard".to_string(), "standard".to_string())]
        );
        assert!(parse_repository_map(&["no-equals".to_string()]).is_err());
        assert!(parse_repository_map(&["=standard".to_string()]).is_err());
        assert!(parse_repository_map(&["standard=".to_string()]).is_err());
    }

    #[test]
    fn aggregate_package_result_carries_options_in_both_formats() {
        let options = AggregateOptions {
            repository_map: vec![
                ("standard".to_string(), "standard".to_string()),
                ("ports".to_string(), "ports".to_string()),
            ],
            no_sources: true,
            disable_publish: true,
            force: DevelGuardBypass::Enforce,
        };
        let CommandOutput { payload, text, .. } =
            aggregate_package_result("SP", "SK", "TP", "TK", &options, false, None);
        assert_eq!(payload["source_project"], "SP");
        assert_eq!(payload["source_package"], "SK");
        assert_eq!(payload["target_project"], "TP");
        assert_eq!(payload["target_package"], "TK");
        assert_eq!(payload["repository_map"][0]["source"], "standard");
        assert_eq!(payload["repository_map"][1]["target"], "ports");
        assert_eq!(payload["no_sources"], true);
        assert_eq!(payload["disable_publish"], true);
        assert_eq!(payload["bypass_devel_guard"], false);
        assert_eq!(payload["dry_run"], false);
        assert_eq!(
            text,
            "source: SP/SK target: TP/TK\ndry_run: false\naggregated package SP/SK into TP/TK (no sources, publish disabled, 2 repository mappings)"
        );
        let CommandOutput { payload, text, .. } = aggregate_package_result(
            "SP",
            "SK",
            "TP",
            "TK",
            &AggregateOptions::default(),
            true,
            Some(vec![
                "[dry-run] would: aggregate package SP/SK into TP/TK (unverified: dry-run does not read source/target meta; live refuses an existing _aggregate or a missing source)".to_string()
            ]),
        );
        assert_eq!(payload["repository_map"], json!([]));
        assert_eq!(payload["no_sources"], false);
        assert_eq!(payload["disable_publish"], false);
        assert_eq!(payload["bypass_devel_guard"], false);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(
            payload["plan"][0],
            "[dry-run] would: aggregate package SP/SK into TP/TK (unverified: dry-run does not read source/target meta; live refuses an existing _aggregate or a missing source)"
        );
        assert_eq!(
            text,
            "source: SP/SK target: TP/TK\ndry_run: true\ndry-run: would aggregate package SP/SK into TP/TK\n[dry-run] would: aggregate package SP/SK into TP/TK (unverified: dry-run does not read source/target meta; live refuses an existing _aggregate or a missing source)"
        );
        let CommandOutput { payload, text, .. } = aggregate_package_result(
            "SP",
            "SK",
            "TP",
            "TK",
            &AggregateOptions {
                force: DevelGuardBypass::Bypass,
                ..Default::default()
            },
            false,
            None,
        );
        assert_eq!(payload["bypass_devel_guard"], true);
        assert_eq!(
            text,
            "source: SP/SK target: TP/TK\ndry_run: false\naggregated package SP/SK into TP/TK (bypass-devel-guard)"
        );
    }

    #[test]
    fn release_package_parses_all_options() {
        let parsed = parse(&["geectl", "remote", "release-package", "P", "K"]);
        assert!(matches!(
            parsed,
            RemoteCommand::ReleasePackage {
                repository: None,
                arch: None,
                target_project: None,
                target_repository: None,
                set_release: None,
                no_delay: false,
                ..
            }
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "release-package",
            "P",
            "K",
            "--repository",
            "standard",
            "--arch",
            "x86_64",
            "--target-project",
            "TP",
            "--target-repository",
            "TR",
            "--set-release",
            "1.0",
            "--no-delay",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::ReleasePackage {
                repository: Some(repository),
                arch: Some(arch),
                target_project: Some(target_project),
                target_repository: Some(target_repository),
                set_release: Some(set_release),
                no_delay: true,
                ..
            } if repository == "standard"
                && arch == "x86_64"
                && target_project == "TP"
                && target_repository == "TR"
                && set_release == "1.0"
        ));
    }

    #[test]
    fn release_package_result_carries_options_in_both_formats() {
        let options = ReleaseOptions {
            repository: Some("standard".to_string()),
            architecture: Some("x86_64".to_string()),
            target_project: Some("TP".to_string()),
            target_repository: Some("TR".to_string()),
            set_release: Some("1.0".to_string()),
            no_delay: true,
        };
        let CommandOutput { payload, text, .. } =
            release_package_result("P", "K", &options, false, None);
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["package"], "K");
        assert_eq!(payload["repository"], "standard");
        assert_eq!(payload["architecture"], "x86_64");
        assert_eq!(payload["target_project"], "TP");
        assert_eq!(payload["target_repository"], "TR");
        assert_eq!(payload["set_release"], "1.0");
        assert_eq!(payload["no_delay"], true);
        assert_eq!(payload["dry_run"], false);
        assert_eq!(
            text,
            "project: P package: K\ndry_run: false\nreleased package K in project P (repository standard, architecture x86_64, to TP/TR, release tag 1.0, no delay)"
        );
        let CommandOutput { payload, text, .. } = release_package_result(
            "P",
            "K",
            &ReleaseOptions::default(),
            true,
            Some(vec!["[dry-run] would: release package P/K".to_string()]),
        );
        assert_eq!(payload["repository"], Value::Null);
        assert_eq!(payload["architecture"], Value::Null);
        assert_eq!(payload["target_project"], Value::Null);
        assert_eq!(payload["target_repository"], Value::Null);
        assert_eq!(payload["set_release"], Value::Null);
        assert_eq!(payload["no_delay"], false);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(payload["plan"][0], "[dry-run] would: release package P/K");
        assert_eq!(
            text,
            "project: P package: K\ndry_run: true\ndry-run: would release package K in project P\n[dry-run] would: release package P/K"
        );
    }

    #[test]
    fn release_project_parses_all_options() {
        let parsed = parse(&["geectl", "remote", "release-project", "P"]);
        assert!(matches!(
            parsed,
            RemoteCommand::ReleaseProject {
                repository: None,
                arch: None,
                target_project: None,
                target_repository: None,
                set_release: None,
                no_delay: false,
                ..
            }
        ));
        let parsed = parse(&[
            "geectl",
            "remote",
            "release-project",
            "P",
            "--repository",
            "standard",
            "--arch",
            "x86_64",
            "--target-project",
            "TP",
            "--target-repository",
            "TR",
            "--set-release",
            "1.0",
            "--no-delay",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::ReleaseProject {
                repository: Some(repository),
                arch: Some(arch),
                target_project: Some(target_project),
                target_repository: Some(target_repository),
                set_release: Some(set_release),
                no_delay: true,
                ..
            } if repository == "standard"
                && arch == "x86_64"
                && target_project == "TP"
                && target_repository == "TR"
                && set_release == "1.0"
        ));
    }

    #[test]
    fn release_project_result_carries_options_in_both_formats() {
        let options = ReleaseOptions {
            repository: Some("standard".to_string()),
            architecture: Some("x86_64".to_string()),
            target_project: Some("TP".to_string()),
            target_repository: Some("TR".to_string()),
            set_release: Some("1.0".to_string()),
            no_delay: true,
        };
        let CommandOutput { payload, text, .. } =
            release_project_result("P", &options, false, None);
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["repository"], "standard");
        assert_eq!(payload["architecture"], "x86_64");
        assert_eq!(payload["target_project"], "TP");
        assert_eq!(payload["target_repository"], "TR");
        assert_eq!(payload["set_release"], "1.0");
        assert_eq!(payload["no_delay"], true);
        assert_eq!(payload["dry_run"], false);
        assert_eq!(
            text,
            "project: P\ndry_run: false\nreleased project P (repository standard, architecture x86_64, to TP/TR, release tag 1.0, no delay)"
        );
        let CommandOutput { payload, text, .. } = release_project_result(
            "P",
            &ReleaseOptions::default(),
            true,
            Some(vec!["[dry-run] would: release project P".to_string()]),
        );
        assert_eq!(payload["repository"], Value::Null);
        assert_eq!(payload["no_delay"], false);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(payload["plan"][0], "[dry-run] would: release project P");
        assert_eq!(
            text,
            "project: P\ndry_run: true\ndry-run: would release project P\n[dry-run] would: release project P"
        );
    }

    #[test]
    fn lock_parses_project_package_and_message() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "lock",
            "P",
            "K",
            "--comment",
            "freeze for release",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::Lock {
                project,
                package: Some(package),
                message: Some(message),
                ..
            } if project == "P" && package == "K" && message == "freeze for release"
        ));
        let parsed = parse(&["geectl", "remote", "lock", "P"]);
        assert!(matches!(
            parsed,
            RemoteCommand::Lock {
                package: None,
                message: None,
                ..
            }
        ));
    }

    #[test]
    fn lock_result_carries_scope_and_message_in_both_formats() {
        let CommandOutput { payload, text, .. } =
            lock_result("P", Some("K"), Some("freeze"), false, None);
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["package"], "K");
        assert_eq!(payload["message"], "freeze");
        assert_eq!(payload["dry_run"], false);
        assert_eq!(
            text,
            "project: P package: K\ndry_run: false\nlocked package K in project P"
        );
        let CommandOutput { payload, text, .. } = lock_result(
            "P",
            None,
            None,
            true,
            Some(vec!["[dry-run] would: lock project P".to_string()]),
        );
        assert_eq!(payload["package"], Value::Null);
        assert_eq!(payload["message"], Value::Null);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(payload["plan"][0], "[dry-run] would: lock project P");
        assert_eq!(
            text,
            "project: P\ndry_run: true\ndry-run: would lock project P\n[dry-run] would: lock project P"
        );
    }

    #[test]
    fn unlock_parses_project_package_and_message() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "unlock",
            "P",
            "K",
            "--comment",
            "release done",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::Unlock {
                project,
                package: Some(package),
                message,
                ..
            } if project == "P" && package == "K" && message == "release done"
        ));
        // The message is required: without `--message` the parse
        // fails, so no unlock is ever filed comment-free.
        assert!(Cli::try_parse_from(["geectl", "remote", "unlock", "P", "K"]).is_err());
    }

    #[test]
    fn unlock_result_carries_scope_and_message_in_both_formats() {
        let CommandOutput { payload, text, .. } =
            unlock_result("P", Some("K"), "release done", false, None);
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["package"], "K");
        assert_eq!(payload["message"], "release done");
        assert_eq!(payload["dry_run"], false);
        assert_eq!(
            text,
            "project: P package: K\ndry_run: false\nunlocked package K in project P"
        );
        let CommandOutput { payload, text, .. } = unlock_result(
            "P",
            None,
            "release done",
            true,
            Some(vec!["[dry-run] would: unlock project P".to_string()]),
        );
        assert_eq!(payload["package"], Value::Null);
        assert_eq!(payload["message"], "release done");
        assert_eq!(payload["dry_run"], true);
        assert_eq!(payload["plan"][0], "[dry-run] would: unlock project P");
        assert_eq!(
            text,
            "project: P\ndry_run: true\ndry-run: would unlock project P\n[dry-run] would: unlock project P"
        );
    }

    #[test]
    fn add_channels_parses_project_package_and_modes() {
        let parsed = parse(&["geectl", "remote", "add-channels", "P", "K", "--enable-all"]);
        assert!(matches!(
            parsed,
            RemoteCommand::AddChannels {
                project,
                package: Some(package),
                enable_all: true,
                skip_disabled: false,
                ..
            } if project == "P" && package == "K"
        ));
        let parsed = parse(&["geectl", "remote", "add-channels", "P"]);
        assert!(matches!(
            parsed,
            RemoteCommand::AddChannels {
                package: None,
                enable_all: false,
                skip_disabled: false,
                ..
            }
        ));
        // The modes exclude each other at parse time, like the
        // library refuses them at the call.
        assert!(
            Cli::try_parse_from([
                "geectl",
                "remote",
                "add-channels",
                "P",
                "--enable-all",
                "--skip-disabled",
            ])
            .is_err()
        );
    }

    #[test]
    fn add_channels_result_carries_scope_and_mode_in_both_formats() {
        let options = AddChannelsOptions {
            enable_all: true,
            ..AddChannelsOptions::default()
        };
        let CommandOutput { payload, text, .. } =
            add_channels_result("P", Some("K"), &options, false, None);
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["package"], "K");
        assert_eq!(payload["enable_all"], true);
        assert_eq!(payload["skip_disabled"], false);
        assert_eq!(payload["dry_run"], false);
        assert_eq!(
            text,
            "project: P package: K\ndry_run: false\nadded channels to package K in project P (enable all)"
        );
        let CommandOutput { payload, text, .. } = add_channels_result(
            "P",
            None,
            &AddChannelsOptions::default(),
            true,
            Some(vec![
                "[dry-run] would: add channels to project P".to_string(),
            ]),
        );
        assert_eq!(payload["package"], Value::Null);
        assert_eq!(payload["enable_all"], false);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(
            payload["plan"][0],
            "[dry-run] would: add channels to project P"
        );
        assert_eq!(
            text,
            "project: P\ndry_run: true\ndry-run: would add channels to project P\n[dry-run] would: add channels to project P"
        );
    }

    #[test]
    fn add_containers_parses_project_package_and_flag() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "add-containers",
            "P",
            "K",
            "--extend-package-names",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::AddContainers {
                project,
                package,
                extend_package_names: true,
                ..
            } if project == "P" && package == "K"
        ));
        let parsed = parse(&["geectl", "remote", "add-containers", "P", "K"]);
        assert!(matches!(
            parsed,
            RemoteCommand::AddContainers {
                extend_package_names: false,
                ..
            }
        ));
        // The package is required: a project-only call fails at
        // parse time, like the server requires the package.
        assert!(Cli::try_parse_from(["geectl", "remote", "add-containers", "P"]).is_err());
    }

    #[test]
    fn add_containers_result_carries_scope_and_flag_in_both_formats() {
        let options = AddContainersOptions {
            extend_package_names: true,
        };
        let CommandOutput { payload, text, .. } =
            add_containers_result("P", "K", &options, false, None);
        assert_eq!(payload["project"], "P");
        assert_eq!(payload["package"], "K");
        assert_eq!(payload["extend_package_names"], true);
        assert_eq!(payload["dry_run"], false);
        assert_eq!(
            text,
            "project: P package: K\ndry_run: false\nadded containers to package K in project P (extend package names)"
        );
        let CommandOutput { payload, text, .. } = add_containers_result(
            "P",
            "K",
            &AddContainersOptions::default(),
            true,
            Some(vec![
                "[dry-run] would: add containers to package P/K".to_string(),
            ]),
        );
        assert_eq!(payload["extend_package_names"], false);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(
            payload["plan"][0],
            "[dry-run] would: add containers to package P/K"
        );
        assert_eq!(
            text,
            "project: P package: K\ndry_run: true\ndry-run: would add containers to package K in project P\n[dry-run] would: add containers to package P/K"
        );
    }

    #[test]
    fn repo_add_requires_arch_and_path() {
        // clap enforces at least one `--arch` and one `--path`:
        // the library refuses an empty arch or path list, so the
        // flags must fail at parse time, not at the call.
        assert!(
            Cli::try_parse_from([
                "geectl",
                "remote",
                "repo-add",
                "P",
                "standard",
                "--path",
                "openSUSE:Factory/standard",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "geectl", "remote", "repo-add", "P", "standard", "--arch", "x86_64",
            ])
            .is_err()
        );
    }

    #[test]
    fn repo_paths_split_on_the_first_slash() {
        assert_eq!(
            parse_repo_paths(&["openSUSE:Factory/standard".to_string()]).unwrap(),
            vec![("openSUSE:Factory".to_string(), "standard".to_string())]
        );
        assert!(parse_repo_paths(&["no-slash".to_string()]).is_err());
        assert!(parse_repo_paths(&["/standard".to_string()]).is_err());
        assert!(parse_repo_paths(&["openSUSE:Factory/".to_string()]).is_err());
    }

    #[test]
    fn list_projects_renders_a_name_table() {
        let text =
            render_project_names(&["openSUSE:Factory".to_string(), "home:alice".to_string()])
                .expect("table renders");
        assert!(text.contains("openSUSE:Factory"));
        assert!(text.contains("home:alice"));
        assert_eq!(
            render_project_names(&[]).expect("table renders"),
            "no projects"
        );
    }

    #[test]
    fn diff_packages_renders_per_file_sections_verbatim() {
        let files = vec![FilePatch {
            filename: "vim.spec".to_string(),
            status: FilePatchStatus::Modified,
            diff: "--- a/vim.spec\n+++ b/vim.spec\n@@ -1 +1 @@\n-old\n+new\n".to_string(),
            binary: false,
            md5: None,
            size: None,
        }];
        let text = render_diff_packages(&files);
        assert!(text.contains("file: vim.spec (modified)"));
        assert!(text.contains("--- a/vim.spec"));
        assert_eq!(render_diff_packages(&[]), "no changes");
    }

    #[test]
    fn file_patch_headers_flatten_a_newline_in_the_file_name() {
        // A file name is server-controlled, and `xml_unescape`
        // decodes `&#10;` into a real newline at parse: the header
        // is one line — `file: <name> (<status>)` — so a crafted
        // name must flatten to a space, not split the header.
        // Both branches render through the same helper.
        let files = vec![
            FilePatch {
                filename: "a\nb.spec".to_string(),
                status: FilePatchStatus::Modified,
                diff: "--- a/x.spec\n+++ b/x.spec\n".to_string(),
                binary: false,
                md5: None,
                size: None,
            },
            FilePatch {
                filename: "c\nd.bin".to_string(),
                status: FilePatchStatus::Added,
                diff: String::new(),
                binary: true,
                md5: Some("d41d8cd98f00b204e9800998ecf8427e".to_string()),
                size: Some(42),
            },
        ];
        let text = render_file_patch_sections(&files);
        let first = text.lines().next().expect("a header line");
        assert_eq!(first, "file: a b.spec (modified)");
        assert!(text.contains("file: c d.bin (added)"), "text: {text}");
        assert!(
            text.contains("binary file, md5: d41d8cd98f00b204e9800998ecf8427e, size: 42 bytes"),
            "text: {text}"
        );
    }

    #[test]
    fn diff_headers_strip_terminal_controls_from_file_names() {
        // A file name is server-controlled, and `xml_unescape`
        // decodes `&#27;` into a real ESC at parse: the diff header
        // must strip it the way the tables do, or a crafted name
        // moves the cursor. The diff body itself stays verbatim.
        let files = vec![FilePatch {
            filename: "a\u{1b}[31m.spec".to_string(),
            status: FilePatchStatus::Modified,
            diff: "--- a/x.spec\n+++ b/x.spec\n".to_string(),
            binary: false,
            md5: None,
            size: None,
        }];
        let text = render_diff_packages(&files);
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(
            text.contains("file: a\u{2026}.spec (modified)"),
            "text: {text}"
        );
        assert!(text.contains("--- a/x.spec"));
        let packages = vec![PackageDiff {
            name: "vim".to_string(),
            status: PackageDiffStatus::Differs,
            files,
            requests: vec![],
        }];
        let text = render_project_diff(&packages).expect("table renders");
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(
            text.contains("file: a\u{2026}.spec (modified)"),
            "text: {text}"
        );
    }

    #[test]
    fn list_staging_projects_parses_project_and_option_flags() {
        let command = parse(&[
            "geectl",
            "remote",
            "list-staging-projects",
            "openSUSE:Factory",
            "--no-requests",
        ]);
        assert!(matches!(
            command,
            RemoteCommand::ListStagingProjects {
                project,
                no_requests: true,
                no_status: false,
            } if project == "openSUSE:Factory"
        ));
    }

    #[test]
    fn staging_project_parses_project_name_and_option_flags() {
        let command = parse(&[
            "geectl",
            "remote",
            "staging-project",
            "openSUSE:Factory",
            "A",
            "--no-status",
        ]);
        assert!(matches!(
            command,
            RemoteCommand::StagingProject {
                project,
                name,
                no_requests: false,
                no_status: true,
            } if project == "openSUSE:Factory" && name == "A"
        ));
    }

    #[test]
    fn staging_lock_commands_parse_project_namespace_and_signature_flags() {
        let command = parse(&[
            "geectl",
            "remote",
            "set-staging-lock",
            "openSUSE:Factory:Staging",
            "--namespace",
            "openSUSE",
            "--user",
            "alice",
            "--reason",
            "hold: freeze",
            "--timestamp",
            "2027-01-01T08:00:00.123456",
        ]);
        assert!(matches!(
            command,
            RemoteCommand::SetStagingLock {
                project,
                namespace,
                user,
                reason,
                timestamp: Some(timestamp),
            } if project == "openSUSE:Factory:Staging"
                && namespace == "openSUSE"
                && user == "alice"
                && reason == "hold: freeze"
                && timestamp == "2027-01-01T08:00:00.123456"
        ));
        let command = parse(&[
            "geectl",
            "remote",
            "staging-lock",
            "openSUSE:Factory:Staging",
            "--namespace",
            "openSUSE",
        ]);
        assert!(matches!(
            command,
            RemoteCommand::StagingLock { project, namespace }
                if project == "openSUSE:Factory:Staging" && namespace == "openSUSE"
        ));
        let command = parse(&[
            "geectl",
            "remote",
            "clear-staging-lock",
            "openSUSE:Factory:Staging",
            "--namespace",
            "openSUSE",
        ]);
        assert!(matches!(
            command,
            RemoteCommand::ClearStagingLock { project, namespace }
                if project == "openSUSE:Factory:Staging" && namespace == "openSUSE"
        ));
    }

    #[test]
    fn staging_lock_timestamp_formats_epoch_and_leap_days() {
        assert_eq!(
            staging_lock_timestamp(0, 0).as_deref(),
            Some("1970-01-01T00:00:00.000000")
        );
        // 2028-02-29T12:34:56 UTC.
        assert_eq!(
            staging_lock_timestamp(1_835_440_496, 123_456).as_deref(),
            Some("2028-02-29T12:34:56.123456")
        );
    }

    #[test]
    fn search_projects_by_person_parses_login_positional() {
        let command = parse(&["geectl", "remote", "search-projects-by-person", "alice"]);
        assert!(matches!(
            command,
            RemoteCommand::SearchProjectsByPerson { userid } if userid == "alice"
        ));
    }

    #[test]
    fn search_packages_by_person_parses_login_positional() {
        let command = parse(&["geectl", "remote", "search-packages-by-person", "alice"]);
        assert!(matches!(
            command,
            RemoteCommand::SearchPackagesByPerson { userid } if userid == "alice"
        ));
    }

    #[test]
    fn count_scmsync_projects_parses_url_prefix_positional() {
        let command = parse(&[
            "geectl",
            "remote",
            "count-scmsync-projects",
            "https://github.com/openSUSE/",
        ]);
        assert!(matches!(
            command,
            RemoteCommand::CountScmsyncProjects { url_prefix }
                if url_prefix == "https://github.com/openSUSE/"
        ));
    }

    #[test]
    fn list_scmsync_projects_parses_url_prefix_positional() {
        let command = parse(&[
            "geectl",
            "remote",
            "list-scmsync-projects",
            "https://github.com/openSUSE/",
        ]);
        assert!(matches!(
            command,
            RemoteCommand::ListScmsyncProjects {
                url_prefix,
                limit: None,
                offset: None,
            } if url_prefix == "https://github.com/openSUSE/"
        ));
    }

    #[test]
    fn list_scmsync_projects_parses_limit_and_offset() {
        let command = parse(&[
            "geectl",
            "remote",
            "list-scmsync-projects",
            "https://github.com/openSUSE/",
            "--limit",
            "2",
            "--offset",
            "1",
        ]);
        assert!(matches!(
            command,
            RemoteCommand::ListScmsyncProjects {
                limit: Some(2),
                offset: Some(1),
                ..
            }
        ));
    }

    #[test]
    fn list_scmsync_projects_renders_names_only() {
        // The id search carries no title, so the table is names only.
        let list = ScmsyncProjectList {
            projects: vec!["home:alice:branches:foo".to_string()],
            matches: 1,
            offset: 0,
        };
        let text =
            render_scmsync_projects("https://github.com/openSUSE/", &list).expect("table renders");
        assert_eq!(text, "NAME\nhome:alice:branches:foo");
    }

    #[test]
    fn list_scmsync_projects_render_flags_a_short_page() {
        let list = ScmsyncProjectList {
            projects: vec!["home:alice:branches:foo".to_string()],
            matches: 2,
            offset: 0,
        };
        let text =
            render_scmsync_projects("https://github.com/openSUSE/", &list).expect("table renders");
        assert!(text.contains("showing 1 of 2 matches"));
    }

    #[test]
    fn list_scmsync_projects_renders_an_empty_list_as_no_projects() {
        let list = ScmsyncProjectList {
            projects: vec![],
            matches: 0,
            offset: 0,
        };
        let text =
            render_scmsync_projects("https://github.com/openSUSE/", &list).expect("table renders");
        assert_eq!(text, "no projects matching 'https://github.com/openSUSE/'");
    }

    #[test]
    fn list_scmsync_projects_render_flags_an_empty_page() {
        // An offset past the last match is an empty page, not no
        // matches: the total says so.
        let list = ScmsyncProjectList {
            projects: vec![],
            matches: 3,
            offset: 5,
        };
        let text =
            render_scmsync_projects("https://github.com/openSUSE/", &list).expect("table renders");
        assert!(text.contains("no projects on this page"));
        assert!(text.contains("3 matches in total"));
    }

    #[test]
    fn staging_workflow_leaves_parse_their_coordinates() {
        assert!(matches!(
            parse(&["geectl", "remote", "list-excluded-requests", "openSUSE:Factory"]),
            RemoteCommand::ListExcludedRequests { project } if project == "openSUSE:Factory"
        ));
        assert!(matches!(
            parse(&[
                "geectl", "remote", "exclude-request", "openSUSE:Factory", "123",
                "--description", "waiting",
            ]),
            RemoteCommand::ExcludeRequest { request: 123, description, .. }
                if description == "waiting"
        ));
        assert!(matches!(
            parse(&[
                "geectl",
                "remote",
                "stage-request",
                "openSUSE:Factory",
                "openSUSE:Factory:Staging:A",
                "123",
                "--remove-exclusion",
            ]),
            RemoteCommand::StageRequest {
                request: 123,
                remove_exclusion: true,
                ..
            }
        ));
        assert!(matches!(
            parse(&[
                "geectl",
                "remote",
                "accept-staging",
                "openSUSE:Factory",
                "openSUSE:Factory:Staging:A",
            ]),
            RemoteCommand::AcceptStaging { force: false, .. }
        ));
        // The exclusion reason is required at parse time, and a
        // non-numeric request never parses as one.
        assert!(
            Cli::try_parse_from([
                "geectl",
                "remote",
                "exclude-request",
                "openSUSE:Factory",
                "123",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "geectl",
                "remote",
                "stage-request",
                "openSUSE:Factory",
                "A",
                "vim",
            ])
            .is_err()
        );
    }

    #[test]
    fn staging_project_json_and_text_carry_state_and_requests() {
        let project = StagingProject {
            name: "openSUSE:Factory:Staging:A".to_string(),
            state: Some("acceptable".to_string()),
            staged_requests: Some(vec![StagedRequest {
                id: 123456,
                request_type: "submit".to_string(),
                creator: "alice".to_string(),
                state: "new".to_string(),
                package: Some("vim".to_string()),
                superseded_by: None,
            }]),
            untracked_requests: Some(vec![]),
            obsolete_requests: None,
            missing_reviews: None,
            building_repositories: None,
            broken_packages: None,
            missing_checks: None,
            checks: None,
        };
        let payload = staging_project_json(&project);
        assert_eq!(payload["name"], "openSUSE:Factory:Staging:A");
        assert_eq!(payload["state"], "acceptable");
        assert_eq!(payload["staged_requests"][0]["id"], 123456);
        assert_eq!(payload["untracked_requests"], json!([]));
        assert_eq!(payload["obsolete_requests"], serde_json::Value::Null);
        let text = render_staging_projects(std::slice::from_ref(&project)).expect("table renders");
        for field in [
            "openSUSE:Factory:Staging:A",
            "acceptable",
            "123456",
            "submit",
            "alice",
            "vim",
        ] {
            assert!(text.contains(field), "staging text misses {field}:\n{text}");
        }
        assert!(text.contains("untracked: none"));
        assert!(!text.contains("obsolete"));
    }

    #[test]
    fn staging_projects_renders_empty_list() {
        assert_eq!(
            render_staging_projects(&[]).expect("table renders"),
            "no staging projects"
        );
    }

    #[test]
    fn unknown_remote_command_fails_to_parse() {
        assert!(Cli::try_parse_from(["geectl", "remote", "frobnicate"]).is_err());
        assert!(Cli::try_parse_from(["geectl", "remote", "cat", "only-one"]).is_err());
    }

    #[test]
    fn batch4_leaves_missing_positionals_fail_with_exit_code_2() {
        // Usage errors exit 2. A semantic rejection (a flag pair the
        // local merge refuses) is a runtime InvalidInput, not a
        // usage error, so it is not pinned here.
        for args in [
            vec!["geectl", "remote", "delete-link", "P"],
            vec!["geectl", "remote", "search-projects-by-person"],
            vec!["geectl", "remote", "count-scmsync-projects"],
            vec!["geectl", "build", "rebuild-package", "P"],
            vec!["geectl", "build", "restart-build", "P"],
            vec!["geectl", "build", "abort-build", "P"],
            vec!["geectl", "remote", "list-staging-projects"],
            vec!["geectl", "remote", "staging-project", "P"],
            vec!["geectl", "remote", "set-project-meta"],
            vec!["geectl", "remote", "set-package-meta", "P"],
            vec!["geectl", "remote", "update-package-meta-from-spec", "P"],
        ] {
            let err = Cli::try_parse_from(args.clone()).unwrap_err();
            assert_eq!(
                err.exit_code(),
                2,
                "args {args:?} must fail as a usage error"
            );
        }
    }

    #[test]
    fn table_aligns_columns_and_trims_trailing_space() {
        let text = render_table(
            &["NAME", "SIZE"],
            &[
                vec!["a".to_string(), "1".to_string()],
                vec!["long-name".to_string(), "22".to_string()],
            ],
        )
        .expect("table renders");
        assert_eq!(text, "NAME      SIZE\na         1\nlong-name 22");
    }

    #[test]
    fn table_strips_control_characters_from_cells() {
        // An escape sequence smuggled in through a server string
        // must not reach the terminal: the sequence is consumed
        // whole, a marker shows where it was, and the printable
        // remainder stays.
        let text =
            render_table(&["NAME"], &[vec!["a\x1b[31mred".to_string()]]).expect("table renders");
        assert_eq!(text, "NAME\na…red");
        assert!(!text.chars().any(|c| c.is_control() && c != '\n'));
    }

    #[test]
    fn table_strips_smuggled_marks_and_flattens_line_breaks() {
        // The shared helper strips bidi, zero-width and Tag
        // characters the old control-only filter let through, and
        // newlines and tabs flatten to spaces so one cell cannot
        // break the row layout.
        let text = render_table(
            &["NAME"],
            &[vec!["a\u{202e}b\u{200b}c\u{e0001}d".to_string()]],
        )
        .expect("table renders");
        assert_eq!(text, "NAME\na…b…c…d");
        let text = render_table(&["NAME"], &[vec!["a\nb\tc".to_string()]]).expect("table renders");
        assert_eq!(text, "NAME\na b c");
    }

    #[test]
    fn list_scmsync_projects_render_strips_control_characters() {
        let list = ScmsyncProjectList {
            projects: vec!["home:alice\x1b[31m".to_string()],
            matches: 1,
            offset: 0,
        };
        let text =
            render_scmsync_projects("https://github.com/openSUSE/", &list).expect("table renders");
        assert!(!text.chars().any(|c| c.is_control() && c != '\n'));
        assert!(text.contains("home:alice"));
        assert!(!text.contains("[31m"));
    }

    #[test]
    fn list_files_payload_carries_md5_but_text_does_not() {
        let listing = DirectoryListing {
            entries: vec![
                SourceFile {
                    name: "vim.spec".to_string(),
                    size: Some(1234),
                    mtime: Some(1_700_000_000),
                    md5: Some("deadbeef".to_string()),
                },
                SourceFile {
                    name: "README".to_string(),
                    size: None,
                    mtime: None,
                    md5: None,
                },
            ],
            linkinfo: None,
            link_present: false,
            link_error: None,
            link_lsrcmd5: None,
            link_xsrcmd5: None,
            serviceinfo: None,
            srcmd5: Some("0123456789abcdef0123456789abcdef".to_string()),
        };
        let payload = json!({
            "srcmd5": listing.srcmd5,
            "files": listing
                .entries
                .iter()
                .map(source_file_json)
                .collect::<Vec<_>>(),
        });
        assert_eq!(payload["srcmd5"], "0123456789abcdef0123456789abcdef");
        assert_eq!(payload["files"][0]["md5"], "deadbeef");
        assert_eq!(payload["files"][1]["md5"], Value::Null);
        let text = render_source_files(&listing.entries).expect("table renders");
        assert!(text.contains("vim.spec"));
        assert!(text.contains("1234"));
        assert!(text.contains("1700000000"));
        assert!(text.contains("README"));
        assert!(!text.contains("deadbeef"));
        assert!(!text.contains("0123456789abcdef0123456789abcdef"));
        assert_eq!(render_source_files(&[]).expect("table renders"), "no files");
    }

    #[test]
    fn list_files_payload_carries_expand_and_link_fields() {
        // The expanded listing's JSON: `expand` records the read,
        // `link_lsrcmd5` the unexpanded revision the expansion
        // was computed from, `link_xsrcmd5` the expanded
        // revision the expansion produced, `link_error` null on
        // a resolved link.
        let listing = DirectoryListing {
            entries: vec![SourceFile {
                name: "foo.spec".to_string(),
                size: Some(1234),
                mtime: Some(1_700_000_000),
                md5: Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string()),
            }],
            linkinfo: Some(("devel:foo".to_string(), "foo".to_string())),
            link_present: true,
            link_error: None,
            link_lsrcmd5: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
            link_xsrcmd5: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
            serviceinfo: None,
            srcmd5: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
        };
        let payload = list_files_payload("home:alice", "foo", None, false, true, &listing);
        assert_eq!(payload["expand"], true);
        assert_eq!(payload["include_deleted"], false);
        assert_eq!(payload["link_lsrcmd5"], "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(payload["link_xsrcmd5"], "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        assert_eq!(payload["link_error"], Value::Null);
        assert_eq!(payload["srcmd5"], "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        // The plain listing of a broken link: `expand` false, the
        // expansion error carried, no binding digest.
        let broken = DirectoryListing {
            link_error: Some("expansion failed".to_string()),
            link_lsrcmd5: None,
            link_xsrcmd5: None,
            ..listing
        };
        let payload = list_files_payload("home:alice", "foo", None, false, false, &broken);
        assert_eq!(payload["expand"], false);
        assert_eq!(payload["link_error"], "expansion failed");
        assert_eq!(payload["link_lsrcmd5"], Value::Null);
        assert_eq!(payload["link_xsrcmd5"], Value::Null);
    }

    #[test]
    fn list_files_payload_carries_service_fields() {
        // A serviced package's JSON carries the service state
        // beside the link fields: the code, the unexpanded-stage
        // binding, and the final expanded identity the service
        // produced — the legs an agent comparing the plain and
        // expanded listings judges. No serviceinfo reads null on
        // every service field, never a guess.
        let listing = DirectoryListing {
            entries: vec![SourceFile {
                name: "_service".to_string(),
                size: Some(1234),
                mtime: Some(1_700_000_000),
                md5: Some("cccccccccccccccccccccccccccccccc".to_string()),
            }],
            linkinfo: None,
            link_present: false,
            link_error: None,
            link_lsrcmd5: None,
            link_xsrcmd5: None,
            serviceinfo: Some(crate::obs::ServiceState {
                code: Some(crate::obs::ServiceCode::Succeeded),
                xsrcmd5: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
                lsrcmd5: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
                error: None,
            }),
            srcmd5: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
        };
        let payload = list_files_payload("home:alice", "foo", None, false, true, &listing);
        assert_eq!(payload["service_code"], "succeeded");
        assert_eq!(
            payload["service_lsrcmd5"],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(
            payload["service_xsrcmd5"],
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
        assert_eq!(payload["service_error"], Value::Null);
        // The codeless identity-only shape: `service_code`
        // null, the lsrcmd5 identity carried.
        let codeless = DirectoryListing {
            serviceinfo: Some(crate::obs::ServiceState {
                code: None,
                xsrcmd5: None,
                lsrcmd5: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
                error: None,
            }),
            ..listing.clone()
        };
        let payload = list_files_payload("home:alice", "foo", None, false, false, &codeless);
        assert_eq!(payload["service_code"], Value::Null);
        assert_eq!(
            payload["service_lsrcmd5"],
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(payload["service_xsrcmd5"], Value::Null);
        assert_eq!(payload["service_error"], Value::Null);
        let plain = DirectoryListing {
            serviceinfo: None,
            ..listing
        };
        let payload = list_files_payload("home:alice", "foo", None, false, false, &plain);
        assert_eq!(payload["service_code"], Value::Null);
        assert_eq!(payload["service_lsrcmd5"], Value::Null);
        assert_eq!(payload["service_xsrcmd5"], Value::Null);
        assert_eq!(payload["service_error"], Value::Null);
    }

    #[test]
    fn list_files_text_carries_the_link_error() {
        // The plain listing of a broken link: the text names the
        // expansion error the JSON carries, flattened to one line,
        // above the file table.
        let listing = DirectoryListing {
            entries: vec![SourceFile {
                name: "_link".to_string(),
                size: None,
                mtime: None,
                md5: None,
            }],
            linkinfo: None,
            link_present: true,
            link_error: Some("patch bad.patch\nfailed to apply".to_string()),
            link_lsrcmd5: None,
            link_xsrcmd5: None,
            serviceinfo: None,
            srcmd5: None,
        };
        let text = render_list_files_text("home:alice", "foo", &listing).expect("text renders");
        assert!(
            text.starts_with(
                "project: home:alice package: foo\nlink_error: patch bad.patch failed to apply\n"
            ),
            "{text}"
        );
        assert!(text.contains("_link"), "{text}");
        // No error, no link_error line.
        let clean = DirectoryListing {
            link_error: None,
            ..listing
        };
        let text = render_list_files_text("home:alice", "foo", &clean).expect("text renders");
        assert!(!text.contains("link_error"), "{text}");
    }

    #[test]
    fn package_log_payload_carries_comment_and_srcmd5_but_text_does_not() {
        let entries = vec![HistoryEntry {
            rev: 3,
            vrev: 3,
            srcmd5: Some("abcd1234".to_string()),
            version: Some("9.1".to_string()),
            time: Some(1_700_000_000),
            user: Some("alice".to_string()),
            comment: Some("Fix a long-standing bug in the parser".to_string()),
            request_id: Some("123456".to_string()),
        }];
        let payload = json!({
            "entries": entries.iter().map(history_entry_json).collect::<Vec<_>>(),
        });
        assert_eq!(
            payload["entries"][0]["comment"],
            "Fix a long-standing bug in the parser"
        );
        assert_eq!(payload["entries"][0]["srcmd5"], "abcd1234");
        let text = render_history(&entries).expect("table renders");
        assert!(text.contains("3"));
        assert!(text.contains("9.1"));
        assert!(text.contains("alice"));
        assert!(text.contains("123456"));
        assert!(!text.contains("abcd1234"));
        assert!(!text.contains("Fix a long-standing bug"));
        assert_eq!(render_history(&[]).expect("table renders"), "no revisions");
    }

    #[test]
    fn revision_patch_renders_per_file_sections_verbatim() {
        let patch = RevisionPatch {
            rev: 5,
            files: vec![
                FilePatch {
                    filename: "a.spec".to_string(),
                    status: FilePatchStatus::Modified,
                    diff: "--- a/a.spec\n+++ b/a.spec\n@@ -1 +1 @@\n-old\n+new\n".to_string(),
                    binary: false,
                    md5: None,
                    size: None,
                },
                FilePatch {
                    filename: "b.txt".to_string(),
                    status: FilePatchStatus::Added,
                    diff: "--- /dev/null\n+++ b/b.txt\n@@ -0,0 +1 @@\n+hello\n".to_string(),
                    binary: false,
                    md5: None,
                    size: None,
                },
            ],
        };
        let text = render_revision_patch(&patch);
        assert!(text.contains("file: a.spec (modified)"));
        assert!(text.contains("file: b.txt (added)"));
        assert!(text.contains("--- a/a.spec"));
        assert!(text.contains("+hello"));
        let payload = json!({
            "files": patch.files.iter().map(file_patch_json).collect::<Vec<_>>(),
        });
        assert_eq!(payload["files"][0]["status"], "modified");
        assert_eq!(payload["files"][1]["status"], "added");
        assert_eq!(
            render_revision_patch(&RevisionPatch {
                rev: 5,
                files: vec![]
            }),
            "no changes in revision 5"
        );
    }

    #[test]
    fn revision_patch_renders_binary_file_with_md5_and_size() {
        let patch = RevisionPatch {
            rev: 5,
            files: vec![
                FilePatch {
                    filename: "foo-1.1.tar.gz".to_string(),
                    status: FilePatchStatus::Added,
                    diff: String::new(),
                    binary: true,
                    md5: Some("22222222222222222222222222222222".to_string()),
                    size: Some(2345),
                },
                FilePatch {
                    filename: "a.spec".to_string(),
                    status: FilePatchStatus::Modified,
                    diff: "--- a/a.spec\n+++ b/a.spec\n@@ -1 +1 @@\n-old\n+new\n".to_string(),
                    binary: false,
                    md5: None,
                    size: None,
                },
            ],
        };
        let text = render_revision_patch(&patch);
        assert!(text.contains("file: foo-1.1.tar.gz (added)"));
        assert!(
            text.contains("binary file, md5: 22222222222222222222222222222222, size: 2345 bytes")
        );
        assert!(text.contains("file: a.spec (modified)"));
        let payload = json!({
            "files": patch.files.iter().map(file_patch_json).collect::<Vec<_>>(),
        });
        assert_eq!(payload["files"][0]["binary"], true);
        assert_eq!(
            payload["files"][0]["md5"],
            "22222222222222222222222222222222"
        );
        assert_eq!(payload["files"][0]["size"].as_u64(), Some(2345));
        assert_eq!(payload["files"][1]["binary"], false);
        assert_eq!(payload["files"][1]["md5"], Value::Null);
        assert_eq!(payload["files"][1]["size"], Value::Null);
    }

    fn sample_project_meta() -> ProjectMeta {
        ProjectMeta {
            name: "openSUSE:Factory".to_string(),
            kind: None,
            title: Some("Factory".to_string()),
            description: Some("The rolling distribution".to_string()),
            url: Some("https://www.opensuse.org".to_string()),
            scmsync: None,
            devel: None,
            persons: vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            groups: vec![],
            repositories: vec![Repository {
                name: "standard".to_string(),
                arch: vec!["x86_64".to_string(), "aarch64".to_string()],
                paths: vec![("openSUSE:Factory".to_string(), "standard".to_string())],
                rebuild: None,
                block: None,
                linkedbuild: None,
                downloads: vec![],
                release_targets: vec![],
                hostsystem: vec![],
            }],
            maintenance: vec![],
        }
    }

    #[test]
    fn project_meta_renders_every_field() {
        let meta = sample_project_meta();
        let payload = project_meta_json(&meta);
        assert_eq!(payload["name"], "openSUSE:Factory");
        assert_eq!(payload["repositories"][0]["arch"][1], "aarch64");
        let text = render_project_meta(&meta);
        assert!(text.contains("name: openSUSE:Factory"));
        assert!(text.contains("title: Factory"));
        assert!(text.contains("person alice (maintainer)"));
        assert!(text.contains("repository standard: arch x86_64, aarch64"));
        assert!(text.contains("paths openSUSE:Factory/standard"));
    }

    #[test]
    fn project_meta_renders_kind_and_maintenance() {
        // Issue #967: the kind and the maintained projects are
        // visible in the text render, so `remote meta` shows a
        // maintenance project as one.
        let meta = full_project_meta();
        let payload = project_meta_json(&meta);
        assert_eq!(payload["kind"], "maintenance");
        assert_eq!(payload["maintenance"][0], "openSUSE:Factory");
        let text = render_project_meta(&meta);
        assert!(text.contains("kind: maintenance"), "text: {text}");
        assert!(
            text.contains("maintenance: openSUSE:Factory"),
            "text: {text}"
        );
    }

    #[test]
    fn project_meta_text_marks_stripped_terminal_controls_in_title_and_description() {
        // Meta title and description are maintainer text and reach
        // the terminal through the meta render: escape sequences,
        // bells, and bidirectional marks are stripped, leaving a
        // marker where characters were removed, while newlines
        // survive. The parse keeps them verbatim — meta is written
        // back to the server (the setter compares the parsed
        // current meta, and branch copies the title/description to
        // the new package), so stripping at the parse would silently
        // rewrite what gets filed.
        let mut meta = sample_project_meta();
        meta.title = Some("Fa\u{1b}[2Jctory".to_string());
        meta.description = Some("The\u{7} rolling\ndistri\u{202e}bution".to_string());
        let text = render_project_meta(&meta);
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert!(!text.contains('\u{202e}'), "text: {text}");
        assert!(text.contains("title: Fa…ctory"), "text: {text}");
        assert!(
            text.contains("description: The… rolling\ndistri…bution"),
            "text: {text}"
        );
    }

    #[test]
    fn package_meta_renders_devel_pair() {
        let meta = PackageMeta {
            name: "vim".to_string(),
            project: "openSUSE:Factory".to_string(),
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: Some("vim".to_string()),
            devel: Some(("editors".to_string(), "vim".to_string())),
            persons: vec![],
            groups: vec![],
            build: vec![],
        };
        let payload = package_meta_json(&meta);
        assert_eq!(payload["devel"]["project"], "editors");
        assert_eq!(payload["devel"]["package"], "vim");
        let text = render_package_meta(&meta);
        assert!(text.contains("name: vim"));
        assert!(text.contains("project: openSUSE:Factory"));
        assert!(text.contains("releasename: vim"));
        assert!(text.contains("devel: editors/vim"));
    }

    #[test]
    fn package_meta_renders_build_flags() {
        let meta = PackageMeta {
            name: "vim".to_string(),
            project: "openSUSE:Factory".to_string(),
            title: None,
            description: None,
            url: None,
            scmsync: None,
            releasename: None,
            devel: None,
            persons: vec![],
            groups: vec![],
            build: vec![
                BuildFlag {
                    enabled: false,
                    repository: Some("openSUSE_Leap_15.6".to_string()),
                    arch: None,
                },
                BuildFlag {
                    enabled: true,
                    repository: Some("openSUSE_Tumbleweed".to_string()),
                    arch: Some("x86_64".to_string()),
                },
                BuildFlag {
                    enabled: false,
                    repository: None,
                    arch: None,
                },
            ],
        };
        let payload = package_meta_json(&meta);
        assert_eq!(payload["build"][0]["enabled"], false);
        assert_eq!(payload["build"][0]["repository"], "openSUSE_Leap_15.6");
        assert!(payload["build"][0]["arch"].is_null());
        assert_eq!(payload["build"][1]["enabled"], true);
        assert_eq!(payload["build"][1]["repository"], "openSUSE_Tumbleweed");
        assert_eq!(payload["build"][1]["arch"], "x86_64");
        assert_eq!(payload["build"][2]["enabled"], false);
        assert!(payload["build"][2]["repository"].is_null());
        assert!(payload["build"][2]["arch"].is_null());
        let text = render_package_meta(&meta);
        assert!(text.contains("build: disable repository=openSUSE_Leap_15.6"));
        assert!(text.contains("build: enable repository=openSUSE_Tumbleweed arch=x86_64"));
        assert!(text.lines().any(|line| line == "build: disable"));
    }

    #[test]
    fn package_scmsync_payload_sanitizes_a_credentialed_stored_scmsync() {
        // A stored credentialed scmsync is server content displayed
        // by design, but the credential must never reach the payload
        // or the text: the report names the sanitized URL, while the
        // repo and branch still resolve from the stored value.
        let CommandOutput { payload, text, .. } = package_scmsync_payload(
            "openSUSE:Factory",
            "systemd",
            Some("https://user:MARKER@src.opensuse.org/pool/systemd#slfo-1.2"),
            None,
        )
        .unwrap();
        assert_eq!(payload["git_backed"], true);
        assert!(!payload.to_string().contains("MARKER"), "{payload}");
        assert_eq!(
            payload["scmsync_url"],
            "https://src.opensuse.org/pool/systemd#slfo-1.2"
        );
        assert_eq!(payload["repo"], "pool/systemd");
        assert_eq!(payload["branch"], "slfo-1.2");
        assert!(!text.contains("MARKER"), "{text}");
        assert!(text.contains("scmsync_url: https://src.opensuse.org/pool/systemd#slfo-1.2"));
    }

    #[test]
    fn package_scmsync_payload_reports_a_git_backed_package() {
        let CommandOutput { payload, text, .. } = package_scmsync_payload(
            "openSUSE:Factory",
            "systemd",
            Some("https://src.opensuse.org/pool/systemd#slfo-1.2"),
            None,
        )
        .unwrap();
        assert_eq!(payload["git_backed"], true);
        assert_eq!(
            payload["scmsync_url"],
            "https://src.opensuse.org/pool/systemd#slfo-1.2"
        );
        assert_eq!(payload["repo"], "pool/systemd");
        assert_eq!(payload["branch"], "slfo-1.2");
        assert!(text.contains("git_backed: true"));
        assert!(text.contains("repo: pool/systemd"));
        assert!(text.contains("branch: slfo-1.2"));
    }

    #[test]
    fn package_scmsync_payload_reports_the_tracking_branch_when_the_fragment_pins_a_commit() {
        let CommandOutput { payload, text, .. } = package_scmsync_payload(
            "openSUSE:Factory",
            "systemd",
            Some(
                "https://src.opensuse.org/pool/systemd?trackingbranch=slfo-1.2#e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa",
            ),
            None,
        )
        .unwrap();
        assert_eq!(payload["git_backed"], true);
        assert_eq!(payload["repo"], "pool/systemd");
        assert_eq!(payload["branch"], "slfo-1.2");
        assert!(text.contains("branch: slfo-1.2"));
    }

    #[test]
    fn package_scmsync_payload_reports_the_tracking_branch_when_the_fragment_is_an_abbreviated_pin()
    {
        let CommandOutput { payload, text, .. } = package_scmsync_payload(
            "openSUSE:Factory",
            "systemd",
            Some("https://src.opensuse.org/pool/systemd?trackingbranch=slfo-1.2#e490820"),
            None,
        )
        .unwrap();
        assert_eq!(payload["git_backed"], true);
        assert_eq!(payload["repo"], "pool/systemd");
        assert_eq!(payload["branch"], "slfo-1.2");
        assert!(text.contains("branch: slfo-1.2"));
    }

    #[test]
    fn package_scmsync_payload_prefers_the_obsinfo_tracking_branch() {
        // The real obsinfo shape: the composed URL carries only
        // `{url}#{revision}`, and the revision is a commit SHA, so
        // without the body's `trackingbranch:` line the branch
        // would read null. Live: SUSE:SLFO:1.2/systemd's obsinfo.
        let CommandOutput { payload, text, .. } = package_scmsync_payload(
            "SUSE:SLFO:1.2",
            "systemd",
            Some("https://src.opensuse.org/pool/systemd#a5cf6407a4e1ca631bbb66f0b14e63b74f925f6e30cd40996ceb16a049d93dd6"),
            Some("slfo-1.2"),
        )
        .unwrap();
        assert_eq!(payload["git_backed"], true);
        assert_eq!(payload["repo"], "pool/systemd");
        assert_eq!(payload["branch"], "slfo-1.2");
        assert!(text.contains("branch: slfo-1.2"));
    }

    #[test]
    fn package_scmsync_payload_reports_an_obs_native_package_as_not_git_backed() {
        let CommandOutput { payload, text, .. } =
            package_scmsync_payload("openSUSE:Factory", "vim", None, None).unwrap();
        assert_eq!(payload["git_backed"], false);
        assert!(payload["scmsync_url"].is_null());
        assert!(payload["repo"].is_null());
        assert!(payload["branch"].is_null());
        assert!(text.contains("git_backed: false"));
    }

    #[test]
    fn package_scmsync_payload_fails_closed_on_an_unparsable_url() {
        let err =
            package_scmsync_payload("openSUSE:Factory", "vim", Some("::::"), None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn package_meta_text_marks_stripped_terminal_controls_in_title_and_description() {
        // Same rule as the project meta: strip at the render only,
        // never at the parse — the title/description round-trip to
        // the server — leaving a marker where characters were
        // removed.
        let meta = PackageMeta {
            name: "vim".to_string(),
            project: "openSUSE:Factory".to_string(),
            title: Some("Vi\u{1b}[2J IMproved".to_string()),
            description: Some("A\rvery long\u{7} description".to_string()),
            url: None,
            scmsync: None,
            releasename: None,
            devel: None,
            persons: vec![],
            groups: vec![],
            build: vec![],
        };
        let text = render_package_meta(&meta);
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\r'), "text: {text}");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert!(text.contains("title: Vi… IMproved"), "text: {text}");
        assert!(
            text.contains("description: A…very long… description"),
            "text: {text}"
        );
    }

    #[test]
    fn search_renders_titles_but_not_descriptions() {
        let packages = vec![PackageMatch {
            name: "vim".to_string(),
            project: "openSUSE:Factory".to_string(),
            title: Some("Vi IMproved".to_string()),
            description: Some("A very long description of the editor".to_string()),
        }];
        let payload = json!({
            "packages": packages.iter().map(package_match_json).collect::<Vec<_>>(),
        });
        assert_eq!(
            payload["packages"][0]["description"],
            "A very long description of the editor"
        );
        let text = render_package_matches("vim", &packages).expect("table renders");
        assert!(text.contains("vim"));
        assert!(text.contains("openSUSE:Factory"));
        assert!(text.contains("Vi IMproved"));
        assert!(!text.contains("A very long description"));
        assert_eq!(
            render_package_matches("nothing", &[]).expect("table renders"),
            "no packages matching 'nothing'"
        );
        assert_eq!(
            render_project_matches("nothing", &[]).expect("table renders"),
            "no projects matching 'nothing'"
        );
    }

    #[test]
    fn owners_render_persons_and_groups() {
        let owners = vec![Owner {
            root_project: "openSUSE:Factory".to_string(),
            project: "openSUSE:Factory".to_string(),
            package: Some("vim".to_string()),
            persons: vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: Some("alice@example.com".to_string()),
                realname: Some("Alice Example".to_string()),
            }],
            groups: vec![NamedRole {
                name: "editors".to_string(),
                role: "bugowner".to_string(),
                email: None,
                realname: None,
            }],
        }];
        let payload = json!({
            "owners": owners.iter().map(owner_json).collect::<Vec<_>>(),
        });
        assert_eq!(payload["owners"][0]["package"], "vim");
        assert_eq!(
            payload["owners"][0]["persons"][0]["email"],
            "alice@example.com"
        );
        assert_eq!(
            payload["owners"][0]["persons"][0]["realname"],
            "Alice Example"
        );
        let text = render_owners(&owners, false);
        assert!(text.contains("openSUSE:Factory openSUSE:Factory vim:"));
        assert!(text.contains("persons: alice (maintainer) <alice@example.com>"));
        assert!(text.contains("groups: editors (bugowner)"));
        assert_eq!(render_owners(&[], false), "no owners");
        let verbose = render_owners(&owners, true);
        assert!(verbose.contains("persons: alice (Alice Example <alice@example.com>)"));
        assert!(verbose.contains("groups: editors (bugowner)"));
    }

    #[test]
    fn owners_render_verbose_renders_realname_and_omits_it_when_absent() {
        let owners = vec![Owner {
            root_project: "openSUSE:Factory".to_string(),
            project: "openSUSE:Factory".to_string(),
            package: Some("vim".to_string()),
            persons: vec![
                NamedRole {
                    name: "alice".to_string(),
                    role: "maintainer".to_string(),
                    email: Some("alice@example.com".to_string()),
                    realname: Some("Alice Example".to_string()),
                },
                NamedRole {
                    name: "bob".to_string(),
                    role: "bugowner".to_string(),
                    email: Some("bob@example.com".to_string()),
                    realname: None,
                },
            ],
            groups: vec![NamedRole {
                name: "editors".to_string(),
                role: "bugowner".to_string(),
                email: None,
                realname: None,
            }],
        }];
        let verbose = render_owners(&owners, true);
        assert!(
            verbose.contains(
                "persons: alice (Alice Example <alice@example.com>), bob (<bob@example.com>)"
            ),
            "verbose owners text misses the verbose persons:\n{verbose}"
        );
        assert!(verbose.contains("groups: editors (bugowner)"));
        // The default rendering is unchanged by the flag's existence.
        let text = render_owners(&owners, false);
        assert!(text.contains(
            "persons: alice (maintainer) <alice@example.com>, bob (bugowner) <bob@example.com>"
        ));
    }

    #[test]
    fn owners_render_empty_root_project_without_leading_space() {
        // The real Container response carries rootproject="": the
        // owner still renders, with no leading space before the
        // project.
        let owners = vec![Owner {
            root_project: String::new(),
            project: "openSUSE:Factory".to_string(),
            package: Some("vim".to_string()),
            persons: vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            groups: vec![],
        }];
        let text = render_owners(&owners, false);
        assert!(text.starts_with("openSUSE:Factory vim:"));
        assert!(text.contains("persons: alice (maintainer)"));
    }

    #[test]
    fn search_text_marks_stripped_terminal_controls_in_titles() {
        // Search titles are maintainer text and reach the terminal
        // through the search tables: escape sequences, bells, and
        // bidirectional marks are stripped, leaving a marker where
        // characters were removed. Descriptions stay JSON-only and
        // are not rendered.
        let packages = vec![PackageMatch {
            name: "vim".to_string(),
            project: "openSUSE:Factory".to_string(),
            title: Some("Vi\u{1b}[2J IMproved".to_string()),
            description: Some("A very long description of the editor".to_string()),
        }];
        let text = render_package_matches("vim", &packages).expect("table renders");
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(text.contains("Vi… IMproved"), "text: {text}");
        assert!(!text.contains("A very long description"), "text: {text}");
        let projects = vec![ProjectMatch {
            name: "devel:languages:python".to_string(),
            title: Some("Py\u{7}thon\u{202e}".to_string()),
            description: None,
        }];
        let text = render_project_matches("python", &projects).expect("table renders");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert!(!text.contains('\u{202e}'), "text: {text}");
        assert!(text.contains("Py…thon…"), "text: {text}");
    }

    #[test]
    fn whois_renders_realname_when_present() {
        let person = Person {
            login: "alice".to_string(),
            email: Some("alice@example.com".to_string()),
            realname: Some("Alice Example".to_string()),
            state: "confirmed".to_string(),
        };
        let text = render_person(&person);
        assert!(text.contains("login: alice"));
        assert!(text.contains("email: alice@example.com"));
        assert!(text.contains("realname: Alice Example"));
        assert!(text.contains("state: confirmed"));
        let payload = person_json(&person);
        assert_eq!(payload["login"], "alice");
        assert_eq!(payload["realname"], "Alice Example");
    }

    #[test]
    fn person_and_role_text_marks_stripped_terminal_controls() {
        // The real name and email are account-holder free text and
        // reach the terminal through the person render and role
        // lines: escape sequences, bells, and bidirectional marks
        // are stripped, leaving a marker where characters were
        // removed. The name is stripped here, not at the meta
        // parse — meta roles round-trip to the server on a role
        // grant, so stripping at the parse would silently rewrite
        // the stored name.
        let person = Person {
            login: "alice".to_string(),
            email: Some("alice\u{1b}[2J@example.com".to_string()),
            realname: Some("Al\u{7}ice\u{202e}".to_string()),
            state: "confirmed".to_string(),
        };
        let text = render_person(&person);
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert!(!text.contains('\u{202e}'), "text: {text}");
        assert!(text.contains("email: alice…@example.com"), "text: {text}");
        assert!(text.contains("realname: Al…ice…"), "text: {text}");
        let role = NamedRole {
            name: "al\u{1b}[2Jice".to_string(),
            role: "maintainer".to_string(),
            realname: None,
            email: Some("alice\u{7}@example.com".to_string()),
        };
        let text = render_named_role(&role);
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert_eq!(text, "al…ice (maintainer) <alice…@example.com>");
    }

    #[test]
    fn project_meta_text_marks_stripped_terminal_controls_in_role_names() {
        // Meta role names reach the terminal through the meta
        // render's role lines: escape sequences, bells, and
        // bidirectional marks are stripped, leaving a marker where
        // characters were removed. The parse keeps them verbatim —
        // meta roles round-trip to the server on a role grant.
        let mut meta = sample_project_meta();
        meta.persons = vec![NamedRole {
            name: "al\u{1b}[2Jice".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }];
        meta.groups = vec![NamedRole {
            name: "ed\u{7}itors".to_string(),
            role: "bugowner".to_string(),
            email: None,
            realname: None,
        }];
        let text = render_project_meta(&meta);
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert!(text.contains("person al…ice (maintainer)"), "text: {text}");
        assert!(text.contains("group ed…itors (bugowner)"), "text: {text}");
    }

    #[test]
    fn owners_render_verbose_marks_stripped_terminal_controls() {
        // The verbose owner form prints the real name and email:
        // escape sequences, bells, and bidirectional marks are
        // stripped, leaving a marker where characters were removed.
        let owners = vec![Owner {
            root_project: "openSUSE:Factory".to_string(),
            project: "openSUSE:Factory".to_string(),
            package: Some("vim".to_string()),
            persons: vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: Some("alice\u{1b}[2J@example.com".to_string()),
                realname: Some("Al\u{7}ice\u{202e}".to_string()),
            }],
            groups: vec![],
        }];
        let text = render_owners(&owners, true);
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert!(!text.contains('\u{202e}'), "text: {text}");
        assert!(
            text.contains("persons: alice (Al…ice… <alice…@example.com>)"),
            "text: {text}"
        );
    }

    #[test]
    fn maintainers_text_marks_stripped_terminal_controls() {
        // The maintainers table prints the name and email: escape
        // sequences, bells, and bidirectional marks are stripped,
        // leaving a marker where characters were removed.
        let maintainers = vec![NamedRole {
            name: "al\u{1b}[2Jice".to_string(),
            role: "maintainer".to_string(),
            email: Some("alice\u{7}@example.com".to_string()),
            realname: None,
        }];
        let text = render_maintainers(&maintainers).expect("table renders");
        assert!(!text.contains('\u{1b}'), "text: {text}");
        assert!(!text.contains('\u{7}'), "text: {text}");
        assert!(text.contains("al…ice"), "text: {text}");
        assert!(text.contains("alice…@example.com"), "text: {text}");
    }

    #[test]
    fn project_diff_renders_table_then_per_package_diffs() {
        let packages = vec![
            PackageDiff {
                name: "same".to_string(),
                status: PackageDiffStatus::Identical,
                files: vec![],
                requests: vec![],
            },
            PackageDiff {
                name: "vim".to_string(),
                status: PackageDiffStatus::Differs,
                files: vec![FilePatch {
                    filename: "vim.spec".to_string(),
                    status: FilePatchStatus::Modified,
                    diff: "--- a/vim.spec\n+++ b/vim.spec\n@@ -1 +1 @@\n-old\n+new\n".to_string(),
                    binary: false,
                    md5: None,
                    size: None,
                }],
                requests: vec!["123".to_string()],
            },
            PackageDiff {
                name: "gone".to_string(),
                status: PackageDiffStatus::OnlyInOld,
                files: vec![],
                requests: vec![],
            },
        ];
        let text = render_project_diff(&packages).expect("table renders");
        assert!(text.contains("same"));
        assert!(text.contains("identical"));
        assert!(text.contains("vim"));
        assert!(text.contains("differs"));
        assert!(text.contains("gone"));
        assert!(text.contains("only-in-old"));
        assert!(text.contains("package vim:"));
        assert!(text.contains("file: vim.spec (modified)"));
        assert!(text.contains("--- a/vim.spec"));
        assert!(text.contains("requests: 123"));
        let payload = json!({
            "packages": packages.iter().map(package_diff_json).collect::<Vec<_>>(),
        });
        assert_eq!(payload["packages"][1]["status"], "differs");
        assert_eq!(payload["packages"][1]["requests"][0], "123");
        assert_eq!(
            render_project_diff(&[]).expect("table renders"),
            "no packages"
        );
    }

    #[test]
    fn project_diff_renders_binary_note_for_binary_files() {
        // A binary file carries no diff text: the section shows
        // the note with its md5 and size, not an empty section.
        let packages = vec![PackageDiff {
            name: "vim".to_string(),
            status: PackageDiffStatus::Differs,
            files: vec![
                FilePatch {
                    filename: "vim.spec".to_string(),
                    status: FilePatchStatus::Modified,
                    diff: "--- a/vim.spec\n+++ b/vim.spec\n".to_string(),
                    binary: false,
                    md5: None,
                    size: None,
                },
                FilePatch {
                    filename: "vim.bin".to_string(),
                    status: FilePatchStatus::Added,
                    diff: String::new(),
                    binary: true,
                    md5: Some("0123456789abcdef0123456789abcdef".to_string()),
                    size: Some(4096),
                },
            ],
            requests: vec![],
        }];
        let text = render_project_diff(&packages).expect("table renders");
        assert!(
            text.contains(
                "file: vim.bin (added)\nbinary file, md5: 0123456789abcdef0123456789abcdef, size: 4096 bytes"
            ),
            "text: {text}"
        );
        assert!(text.contains("file: vim.spec (modified)"), "text: {text}");
    }

    #[test]
    fn link_target_result_carries_target_in_both_formats() {
        let CommandOutput { payload, text, .. } = link_target_result(
            "openSUSE:Factory",
            "vim",
            &Some(("editors".to_string(), "vim".to_string())),
        );
        assert_eq!(payload["target"]["project"], "editors");
        assert_eq!(payload["target"]["package"], "vim");
        assert_eq!(
            text,
            "project: openSUSE:Factory package: vim\nlink: editors/vim"
        );
        let CommandOutput { payload, text, .. } =
            link_target_result("openSUSE:Factory", "vim", &None);
        assert_eq!(payload["target"], Value::Null);
        assert_eq!(text, "project: openSUSE:Factory package: vim\nno link");
    }

    #[test]
    fn expand_link_result_carries_merged_files_in_both_formats() {
        let expanded = ExpandedLink {
            files: vec![
                SourceFile {
                    name: "foo.spec".to_string(),
                    size: Some(100),
                    mtime: None,
                    md5: Some("11111111111111111111111111111111".to_string()),
                },
                SourceFile {
                    name: "newfile".to_string(),
                    size: Some(400),
                    mtime: None,
                    md5: Some("77777777777777777777777777777777".to_string()),
                },
            ],
            target: Some(("openSUSE:Factory".to_string(), "foo".to_string())),
            baserev: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
            branch: true,
            levels: vec![],
        };
        let CommandOutput { payload, text, .. } =
            expand_link_result("home:alice", "foo", None, &expanded).expect("table renders");
        assert_eq!(payload["target"]["project"], "openSUSE:Factory");
        assert_eq!(payload["target"]["package"], "foo");
        assert_eq!(payload["baserev"], "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(payload["branch"], true);
        assert_eq!(payload["files"][0]["name"], "foo.spec");
        assert_eq!(
            payload["files"][0]["md5"],
            "11111111111111111111111111111111"
        );
        assert_eq!(payload["files"][0]["size"], 100);
        assert_eq!(payload["files"][1]["name"], "newfile");
        assert_eq!(payload["files"][1]["size"], 400);
        assert!(text.contains(
            "link: openSUSE:Factory/foo baserev: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa (branch)"
        ));
        assert!(text.contains("foo.spec"));
        assert!(text.contains("newfile"));
        assert!(text.contains("foo.spec 100  -"));
        assert!(text.contains("newfile  400  -"));
        let plain = ExpandedLink {
            files: vec![],
            target: None,
            baserev: None,
            branch: false,
            levels: vec![],
        };
        let CommandOutput { payload, text, .. } =
            expand_link_result("openSUSE:Factory", "foo", None, &plain).expect("table renders");
        assert_eq!(payload["target"], Value::Null);
        assert_eq!(payload["branch"], false);
        assert!(text.contains("no link"));
        assert!(text.contains("no files"));
    }

    #[test]
    fn cat_result_is_verbatim_with_rev_null_or_some() {
        let CommandOutput { payload, text, .. } = cat_result(
            "openSUSE:Factory",
            "vim",
            "vim.spec",
            None,
            "Name: vim\n".to_string(),
        );
        assert_eq!(payload["rev"], Value::Null);
        assert_eq!(payload["content"], "Name: vim\n");
        assert_eq!(text, "Name: vim\n");
        let CommandOutput { payload, text, .. } = cat_result(
            "openSUSE:Factory",
            "vim",
            "vim.spec",
            Some(RevisionSpec::Rev(12)),
            "Name: vim\n".to_string(),
        );
        assert_eq!(payload["rev"], 12);
        assert_eq!(text, "Name: vim\n");
        let CommandOutput { payload, text, .. } = cat_result(
            "openSUSE:Factory",
            "vim",
            "vim.spec",
            Some(RevisionSpec::Md5(
                "0123456789abcdef0123456789abcdef".to_string(),
            )),
            "Name: vim\n".to_string(),
        );
        assert_eq!(payload["rev"], "0123456789abcdef0123456789abcdef");
        assert_eq!(text, "Name: vim\n");
        // The `Sha` arm exists for match exhaustiveness only: the
        // client refuses a SHA before the result renders, so a live
        // `cat` never carries one.
        let CommandOutput { payload, text, .. } = cat_result(
            "openSUSE:Factory",
            "vim",
            "vim.spec",
            Some(RevisionSpec::Sha(
                "0123456789abcdef0123456789abcdef01234567".to_string(),
            )),
            "Name: vim\n".to_string(),
        );
        assert_eq!(payload["rev"], "0123456789abcdef0123456789abcdef01234567");
        assert_eq!(text, "Name: vim\n");
    }

    #[test]
    fn download_result_carries_path_size_and_rev() {
        // The expected path strings come from the path's display:
        // a `/tmp/...` literal renders with backslashes on Windows.
        let path = Path::new("/tmp/vim-9.1.tar.gz");
        let CommandOutput { payload, text, .. } =
            download_result("openSUSE:Factory", "vim", "vim-9.1.tar.gz", None, path, 6);
        assert_eq!(payload["project"], "openSUSE:Factory");
        assert_eq!(payload["package"], "vim");
        assert_eq!(payload["file"], "vim-9.1.tar.gz");
        assert_eq!(payload["rev"], Value::Null);
        assert_eq!(
            payload["path"].as_str().unwrap(),
            path.to_string_lossy().as_ref()
        );
        assert_eq!(payload["size_bytes"], 6);
        assert_eq!(
            text,
            format!(
                "project: openSUSE:Factory package: vim file: vim-9.1.tar.gz\ndownloaded vim-9.1.tar.gz (6 bytes) to {}",
                path.display()
            )
        );
        let CommandOutput { payload, text, .. } = download_result(
            "openSUSE:Factory",
            "vim",
            "vim-9.1.tar.gz",
            Some(&RevisionSpec::Rev(2)),
            path,
            6,
        );
        assert_eq!(payload["rev"], "2");
        assert!(text.contains("downloaded vim-9.1.tar.gz (6 bytes)"));
        let md5 = RevisionSpec::parse("AABBCCDDAABBCCDDAABBCCDDAABBCCDD").unwrap();
        let CommandOutput { payload, .. } = download_result(
            "openSUSE:Factory",
            "vim",
            "vim-9.1.tar.gz",
            Some(&md5),
            path,
            6,
        );
        assert_eq!(payload["rev"], "aabbccddaabbccddaabbccddaabbccdd");
    }

    #[test]
    fn list_packages_result_renders_table_or_empty_line() {
        let CommandOutput { payload, text, .. } = list_packages_result(
            "openSUSE:Factory",
            vec!["curl".to_string(), "vim".to_string()],
        )
        .expect("table renders");
        assert_eq!(payload["project"], "openSUSE:Factory");
        assert_eq!(payload["packages"][0], "curl");
        assert_eq!(payload["packages"][1], "vim");
        assert_eq!(text, "project: openSUSE:Factory\nNAME\ncurl\nvim");
        let CommandOutput { payload, text, .. } =
            list_packages_result("openSUSE:Factory", vec![]).expect("table renders");
        assert_eq!(payload["packages"], json!([]));
        assert_eq!(text, "project: openSUSE:Factory\nno packages");
    }

    #[test]
    fn devel_packages_result_renders_table_or_empty_line() {
        let CommandOutput { payload, text, .. } =
            devel_packages_result("devel:languages:python", vec!["foo".to_string()])
                .expect("table renders");
        assert_eq!(payload["devel_project"], "devel:languages:python");
        assert_eq!(payload["packages"][0], "foo");
        assert_eq!(text, "devel-project: devel:languages:python\nNAME\nfoo");
        let CommandOutput { payload, text, .. } =
            devel_packages_result("devel:languages:python", vec![]).expect("table renders");
        assert_eq!(payload["packages"], json!([]));
        assert_eq!(text, "devel-project: devel:languages:python\nno packages");
    }

    #[test]
    fn maintainers_result_renders_table_or_empty_line() {
        let CommandOutput { payload, text, .. } = maintainers_result(
            "openSUSE:Factory",
            "vim",
            vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: Some("alice@example.com".to_string()),
                realname: None,
            }],
        )
        .expect("table renders");
        assert_eq!(payload["maintainers"][0]["name"], "alice");
        assert_eq!(payload["maintainers"][0]["role"], "maintainer");
        assert_eq!(payload["maintainers"][0]["email"], "alice@example.com");
        assert!(text.contains("NAME"));
        assert!(text.contains("alice"));
        assert!(text.contains("maintainer"));
        assert!(text.contains("EMAIL"));
        assert!(text.contains("alice@example.com"));
        let CommandOutput { payload, text, .. } =
            maintainers_result("openSUSE:Factory", "vim", vec![]).expect("table renders");
        assert_eq!(payload["maintainers"], json!([]));
        assert_eq!(
            text,
            "project: openSUSE:Factory package: vim\nno maintainers"
        );
    }

    #[test]
    fn project_maintainers_result_renders_table_or_empty_line() {
        let CommandOutput { payload, text, .. } = project_maintainers_result(
            "openSUSE:Tools",
            vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: Some("alice@example.com".to_string()),
                realname: None,
            }],
        )
        .expect("table renders");
        assert_eq!(payload["project"], "openSUSE:Tools");
        assert_eq!(payload["maintainers"][0]["name"], "alice");
        assert_eq!(payload["maintainers"][0]["role"], "maintainer");
        assert_eq!(payload["maintainers"][0]["email"], "alice@example.com");
        assert!(text.contains("NAME"));
        assert!(text.contains("alice"));
        assert!(text.contains("maintainer"));
        assert!(text.contains("EMAIL"));
        assert!(text.contains("alice@example.com"));
        let CommandOutput { payload, text, .. } =
            project_maintainers_result("openSUSE:Tools", vec![]).expect("table renders");
        assert_eq!(payload["maintainers"], json!([]));
        assert_eq!(text, "project: openSUSE:Tools\nno maintainers");
    }

    #[test]
    fn obs_maintainers_with_scope_flags_the_project_fallback() {
        let owners = vec![
            Owner {
                root_project: "openSUSE:Factory".to_string(),
                project: "devel:languages:perl".to_string(),
                package: Some("perl-Mojolicious".to_string()),
                persons: vec![
                    NamedRole {
                        name: "alice".to_string(),
                        role: "maintainer".to_string(),
                        email: Some("alice@example.com".to_string()),
                        realname: None,
                    },
                    NamedRole {
                        name: "bob".to_string(),
                        role: "bugowner".to_string(),
                        email: Some("bob@example.com".to_string()),
                        realname: None,
                    },
                ],
                groups: vec![],
            },
            Owner {
                root_project: "openSUSE:Factory".to_string(),
                project: "openSUSE:Factory".to_string(),
                package: None,
                persons: vec![NamedRole {
                    name: "carol".to_string(),
                    role: "maintainer".to_string(),
                    email: None,
                    realname: None,
                }],
                groups: vec![NamedRole {
                    name: "factory-maintainers".to_string(),
                    role: "maintainer".to_string(),
                    email: None,
                    realname: None,
                }],
            },
        ];
        let rows = obs_maintainers_with_scope(&owners, "perl-Mojolicious");
        assert_eq!(
            rows,
            vec![
                (
                    "alice".to_string(),
                    ObsMaintainerScope::Package,
                    Some("alice@example.com".to_string())
                ),
                ("carol".to_string(), ObsMaintainerScope::Project, None),
                (
                    "factory-maintainers".to_string(),
                    ObsMaintainerScope::Project,
                    None
                ),
            ]
        );
    }

    #[test]
    fn union_maintainers_merges_both_indexes() {
        let merged = union_maintainers(
            vec![
                (
                    "bob".to_string(),
                    ObsMaintainerScope::Package,
                    Some("bob@example.com".to_string()),
                ),
                ("carol".to_string(), ObsMaintainerScope::Project, None),
            ],
            vec![
                "alice".to_string(),
                "bob".to_string(),
                "@pkg-group".to_string(),
            ],
        );
        assert_eq!(
            merged
                .iter()
                .map(|row| row.name.as_str())
                .collect::<Vec<_>>(),
            vec!["@pkg-group", "alice", "bob", "carol"]
        );
        let bob = &merged[2];
        assert_eq!(bob.sources, vec!["obs", "git"]);
        assert_eq!(bob.obs_scope, Some(ObsMaintainerScope::Package));
        assert_eq!(bob.email.as_deref(), Some("bob@example.com"));
        let alice = &merged[1];
        assert_eq!(alice.sources, vec!["git"]);
        assert_eq!(alice.obs_scope, None);
        assert_eq!(alice.email, None);
        let carol = &merged[3];
        assert_eq!(carol.sources, vec!["obs"]);
        assert_eq!(carol.obs_scope, Some(ObsMaintainerScope::Project));
    }

    #[test]
    fn maintainership_repo_url_prefers_the_project_repo() {
        // The live perl shape: the package repo and the project repo.
        let body = "mtime: 1794059301\ncommit: abc\nurl: https://src.opensuse.org/perl/perl-Mojolicious\nrevision: abc\nprojectscmsync: https://src.opensuse.org/perl/_ObsPrj\n";
        assert_eq!(
            maintainership_repo_url(Some((
                "https://src.opensuse.org/perl/perl-Mojolicious#abc".to_string(),
                Some(body.to_string())
            ))),
            Some("https://src.opensuse.org/perl/_ObsPrj".to_string())
        );
        // No project repo: the package repo itself.
        let body = "mtime: 1\nurl: https://src.opensuse.org/xmpp/libstrophe\nrevision: abc\n";
        assert_eq!(
            maintainership_repo_url(Some((
                "https://src.opensuse.org/xmpp/libstrophe#abc".to_string(),
                Some(body.to_string())
            ))),
            Some("https://src.opensuse.org/xmpp/libstrophe#abc".to_string())
        );
        // A URL from the meta carries no obsinfo body, so there is
        // no project repo to prefer.
        assert_eq!(
            maintainership_repo_url(Some((
                "https://src.opensuse.org/xmpp/libstrophe#abc".to_string(),
                None
            ))),
            Some("https://src.opensuse.org/xmpp/libstrophe#abc".to_string())
        );
        assert_eq!(maintainership_repo_url(None), None);
    }

    #[test]
    fn union_maintainers_package_scope_wins_over_project() {
        let merged = union_maintainers(
            vec![
                ("alice".to_string(), ObsMaintainerScope::Project, None),
                (
                    "alice".to_string(),
                    ObsMaintainerScope::Package,
                    Some("alice@example.com".to_string()),
                ),
            ],
            vec![],
        );
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].obs_scope, Some(ObsMaintainerScope::Package));
        assert_eq!(merged[0].email.as_deref(), Some("alice@example.com"));
    }

    #[test]
    fn union_maintainers_matches_names_case_insensitively() {
        // An OBS/Gitea login case divergence is one person, not
        // two rows: the first-seen spelling wins, and the row
        // carries both sources and the OBS email.
        let merged = union_maintainers(
            vec![
                (
                    "Alice".to_string(),
                    ObsMaintainerScope::Package,
                    Some("alice@example.com".to_string()),
                ),
                ("bob".to_string(), ObsMaintainerScope::Project, None),
            ],
            vec!["alice".to_string(), "BOB".to_string()],
        );
        assert_eq!(merged.len(), 2);
        let alice = &merged[0];
        assert_eq!(alice.name, "Alice");
        assert_eq!(alice.sources, vec!["obs", "git"]);
        assert_eq!(alice.obs_scope, Some(ObsMaintainerScope::Package));
        assert_eq!(alice.email.as_deref(), Some("alice@example.com"));
        let bob = &merged[1];
        assert_eq!(bob.name, "bob");
        assert_eq!(bob.sources, vec!["obs", "git"]);
        assert_eq!(bob.obs_scope, Some(ObsMaintainerScope::Project));
        // The same divergence inside the OBS index alone.
        let merged = union_maintainers(
            vec![
                ("Alice".to_string(), ObsMaintainerScope::Project, None),
                (
                    "alice".to_string(),
                    ObsMaintainerScope::Package,
                    Some("alice@example.com".to_string()),
                ),
            ],
            vec![],
        );
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].name, "Alice");
        assert_eq!(merged[0].obs_scope, Some(ObsMaintainerScope::Package));
        assert_eq!(merged[0].email.as_deref(), Some("alice@example.com"));
    }

    #[test]
    fn git_maintainers_for_package_maps_not_found_to_status() {
        // The --instance path resolves the alias's own token
        // variables. Both set is a configuration error, so the
        // file variable is pinned unset alongside the token set.
        let _token = RestoreVar::set("GEECTL_GITEA_TOKEN_TEST", "test-token");
        let _token_file = RestoreVar::remove("GEECTL_GITEA_TOKEN_FILE_TEST");
        let debug = Debug::new(false, false);
        let instances = vec![("test".to_string(), "https://src.opensuse.org".to_string())];
        let scmsync = Some((
            "https://src.opensuse.org/pool/systemd#abc".to_string(),
            None,
        ));
        let url = "https://src.opensuse.org/api/v1/repos/pool/systemd/raw/_maintainership.json";
        // No file at all: the read 404s.
        let http = FakeHttp::new().with_get_error(url, ErrorKind::NotFound);
        let git = git_maintainers_for_package(
            &http,
            &debug,
            Some("test"),
            &instances,
            "systemd",
            scmsync.clone(),
        )
        .unwrap();
        assert_eq!(git.repo.as_deref(), Some("pool/systemd"));
        assert_eq!(git.status, "no-file");
        assert!(git.names.is_empty());
        // A 410 is gone for good, not "no file": it stays an
        // error instead of reading as an empty git side.
        let http = FakeHttp::new().with_get_error_status(url, ErrorKind::NotFound, 410);
        let err = git_maintainers_for_package(
            &http,
            &debug,
            Some("test"),
            &instances,
            "systemd",
            scmsync.clone(),
        )
        .err()
        .expect("a 410 maintainership read is an error");
        assert_eq!(err.status(), Some(410));
        // A file without an entry for the package.
        let http = FakeHttp::new().with_get(
            url,
            r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": ["project_owner1"], "groups": []}, "packages": {"other": {"users": ["alice"], "groups": []}}}"#,
        );
        let git = git_maintainers_for_package(
            &http,
            &debug,
            Some("test"),
            &instances,
            "systemd",
            scmsync,
        )
        .unwrap();
        assert_eq!(git.repo.as_deref(), Some("pool/systemd"));
        assert_eq!(git.status, "no-entry");
        assert!(git.names.is_empty());
        // No scmsync at all: no git side.
        let git =
            git_maintainers_for_package(&http, &debug, Some("test"), &instances, "systemd", None)
                .unwrap();
        assert_eq!(git.repo, None);
        assert_eq!(git.status, "no-scmsync");
        assert!(git.names.is_empty());
    }

    #[test]
    fn gitea_client_for_scmsync_uses_the_configured_instance_token_without_flags() {
        // The no-flag path resolves the token for the host the
        // scmsync URL names: the alias matching that host wins
        // over the plain variables, and the client is built for
        // that host. The fake home keeps the developer's real
        // config out of the read.
        let _env = crate::obs::test_support::pin_effective_env_unset();
        let home = TestTempDir::new("scmsync-noflag");
        home.keep();
        let xdg = home.0.join("xdg");
        let _home = RestoreVar::set("HOME", home.0.to_str().unwrap());
        let _xdg = RestoreVar::set("XDG_CONFIG_HOME", xdg.to_str().unwrap());
        let _url = RestoreVar::remove(config::GITEA_URL_VAR);
        let _token = RestoreVar::set(GITEA_TOKEN_VAR, "plain-token");
        let _token_file = RestoreVar::remove(GITEA_TOKEN_FILE_VAR);
        let _alias_token = RestoreVar::set("GEECTL_GITEA_TOKEN_TEST", "alias-token");
        let _alias_token_file = RestoreVar::remove("GEECTL_GITEA_TOKEN_FILE_TEST");
        let debug = Debug::new(false, false);
        let instances = vec![("test".to_string(), "https://src.opensuse.org".to_string())];
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/pool/systemd",
            r#"{"owner": {"login": "pool"}, "name": "systemd", "full_name": "pool/systemd", "default_branch": "factory", "private": false, "clone_url": "https://src.opensuse.org/pool/systemd.git", "ssh_url": "gitea@src.opensuse.org:pool/systemd.git"}"#,
        );
        let (client, parsed) = gitea_client_for_scmsync(
            &http,
            &debug,
            "https://src.opensuse.org/pool/systemd#abc",
            None,
            &instances,
        )
        .unwrap();
        assert_eq!(client.base_url(), "https://src.opensuse.org");
        assert_eq!(parsed.owner, "pool");
        assert_eq!(parsed.repo, "systemd");
        let repo = client.repo_get("pool", "systemd").unwrap();
        assert_eq!(repo.full_name, "pool/systemd");
        // The recorded bearer proves the alias token — the
        // configured instance's token for this host — went to
        // the request, not the plain token.
        assert_eq!(
            http.get_bearer_tokens(),
            vec![(
                "https://src.opensuse.org/api/v1/repos/pool/systemd".to_string(),
                Some("alias-token".to_string())
            )]
        );
    }

    #[test]
    fn gitea_client_for_scmsync_rejects_a_malformed_source() {
        // A malformed scmsync source stays an error at this seam:
        // the parse refuses it before any token is resolved or
        // any request is sent.
        let http = FakeHttp::new();
        let debug = Debug::new(false, false);
        let instances: Vec<(String, String)> = vec![];
        for source in [
            "not-a-scmsync-url",
            "https://src.opensuse.org/only-an-owner",
        ] {
            match gitea_client_for_scmsync(&http, &debug, source, None, &instances) {
                Ok(_) => panic!("a malformed scmsync source must fail: {source}"),
                Err(err) => {
                    assert_eq!(err.kind(), ErrorKind::InvalidInput);
                    assert!(err.context.contains(source));
                }
            }
        }
    }

    #[test]
    fn maintainers_union_result_carries_git_status_and_sources() {
        let merged = union_maintainers(
            vec![(
                "bob".to_string(),
                ObsMaintainerScope::Package,
                Some("bob@example.com".to_string()),
            )],
            vec!["alice".to_string(), "bob".to_string()],
        );
        let CommandOutput { payload, text, .. } = maintainers_union_result(
            "devel:languages:perl",
            "perl-Mojolicious",
            Some("perl/_ObsPrj"),
            "ok",
            merged,
        )
        .expect("table renders");
        assert_eq!(payload["git_repo"], "perl/_ObsPrj");
        assert_eq!(payload["git_status"], "ok");
        assert_eq!(payload["maintainers"][0]["name"], "alice");
        assert_eq!(payload["maintainers"][0]["sources"], json!(["git"]));
        assert_eq!(payload["maintainers"][0]["obs_scope"], Value::Null);
        assert_eq!(payload["maintainers"][0]["email"], Value::Null);
        assert_eq!(payload["maintainers"][1]["name"], "bob");
        assert_eq!(payload["maintainers"][1]["sources"], json!(["obs", "git"]));
        assert_eq!(payload["maintainers"][1]["obs_scope"], "package");
        assert_eq!(payload["maintainers"][1]["email"], "bob@example.com");
        assert!(text.contains("git: perl/_ObsPrj"));
        assert!(text.contains("alice"));
        assert!(text.contains("bob"));
        assert!(text.contains("obs, git"));
        assert!(text.contains("bob@example.com"));
        let CommandOutput { payload, text, .. } =
            maintainers_union_result("openSUSE:Factory", "vim", None, "no-scmsync", vec![])
                .expect("table renders");
        assert_eq!(payload["git_repo"], Value::Null);
        assert_eq!(payload["git_status"], "no-scmsync");
        assert_eq!(payload["maintainers"], json!([]));
        assert_eq!(
            text,
            "project: openSUSE:Factory package: vim\ngit: none\nno maintainers"
        );
        let CommandOutput { text, .. } = maintainers_union_result(
            "openSUSE:Factory",
            "vim",
            Some("pool/vim"),
            "no-entry",
            vec![],
        )
        .expect("table renders");
        assert!(text.contains("git: pool/vim (no entry for vim)"));
        let CommandOutput { text, .. } = maintainers_union_result(
            "openSUSE:Factory",
            "vim",
            Some("pool/vim"),
            "no-file",
            vec![],
        )
        .expect("table renders");
        assert!(text.contains("git: pool/vim (no _maintainership.json)"));
    }

    #[test]
    fn sle_membership_result_carries_verdict_and_config() {
        let membership = SleMembership {
            config: crate::obs::SleRoutingConfig {
                allow_source_in_sle: false,
                sle_project: Some("SUSE:SLE-16:GA".to_string()),
                slfo_packagelist_file: None,
                pseudometa_project: "openSUSE:Leap:16.0:Staging".to_string(),
                pseudometa_package: "dashboard".to_string(),
                required_source_maintainer: None,
                devel_whitelist: Vec::new(),
                devel_project_enforce: false,
            },
            kind: SleMembershipKind::SleBase {
                sle_project: "SUSE:SLE-16:GA".to_string(),
            },
        };
        let CommandOutput { payload, text, .. } =
            sle_membership_result("openSUSE:Leap:16.0", "vim", &membership);
        assert_eq!(payload["project"], "openSUSE:Leap:16.0");
        assert_eq!(payload["package"], "vim");
        assert_eq!(payload["membership"], "sle-base");
        assert_eq!(payload["sle_project"], "SUSE:SLE-16:GA");
        assert_eq!(payload["config"]["allow_source_in_sle"], false);
        assert_eq!(
            text,
            "project: openSUSE:Leap:16.0 package: vim\nmembership: sle-base (submit to SUSE:SLE-16:GA through the SLE workflow)"
        );
    }

    #[test]
    fn devel_project_result_carries_pair_or_none_line() {
        let CommandOutput { payload, text, .. } = devel_project_result(
            "openSUSE:Factory",
            "vim",
            Some(DevelRecord {
                project: "editors".to_string(),
                package: "vim".to_string(),
                source: DevelSource::ObsMeta,
            }),
        );
        assert_eq!(payload["project"], "openSUSE:Factory");
        assert_eq!(payload["package"], "vim");
        assert_eq!(payload["devel_project"], "editors");
        assert_eq!(payload["devel_package"], "vim");
        assert_eq!(payload["source"], "obs-meta");
        assert_eq!(
            text,
            "project: openSUSE:Factory package: vim\ndevel project: editors package: vim (source: obs-meta)"
        );
        let CommandOutput { payload, text, .. } =
            devel_project_result("openSUSE:Factory", "vim", None);
        assert_eq!(payload["project"], "openSUSE:Factory");
        assert_eq!(payload["devel_project"], Value::Null);
        assert_eq!(payload["devel_package"], Value::Null);
        assert_eq!(payload["source"], Value::Null);
        assert_eq!(
            text,
            "project: openSUSE:Factory package: vim\nno devel project"
        );
        // A non-Factory target is the query coordinate, not the
        // answer: the header carries it so two runs cannot be
        // confused in text mode.
        let CommandOutput { payload, text, .. } = devel_project_result(
            "test:factory",
            "vim",
            Some(DevelRecord {
                project: "test:devel".to_string(),
                package: "vim".to_string(),
                source: DevelSource::DevelPackages,
            }),
        );
        assert_eq!(payload["source"], "devel-packages");
        assert_eq!(
            text,
            "project: test:factory package: vim\ndevel project: test:devel package: vim (source: devel-packages)"
        );
    }

    #[test]
    fn versions_result_carries_a_row_per_product() {
        let CommandOutput { payload, text, .. } = versions_result(
            "vim",
            vec![
                ProductVersion {
                    product: "openSUSE:Factory".to_string(),
                    version: Some("9.1".to_string()),
                },
                ProductVersion {
                    product: "openSUSE:Leap:16.0".to_string(),
                    version: None,
                },
            ],
        )
        .expect("table renders");
        assert_eq!(payload["package"], "vim");
        assert_eq!(payload["versions"][0]["product"], "openSUSE:Factory");
        assert_eq!(payload["versions"][0]["version"], "9.1");
        assert_eq!(payload["versions"][1]["product"], "openSUSE:Leap:16.0");
        assert_eq!(payload["versions"][1]["version"], Value::Null);
        assert_eq!(
            text,
            "package: vim\nproduct            version\nopenSUSE:Factory   9.1\nopenSUSE:Leap:16.0 -"
        );
    }

    #[test]
    fn versions_result_strips_bidi_marks_from_a_canned_spec_version() {
        // A crafted `Version:` line carrying bidi/mark characters
        // must not survive into the table: the strip at the render
        // leaves its marker where the run was removed. The payload
        // keeps the version raw, like the other builders.
        let version = extract_spec_version("Name: foo\nVersion: 1.0\u{202e}2.0\nRelease: 1\n");
        let CommandOutput { payload, text, .. } = versions_result(
            "foo",
            vec![ProductVersion {
                product: "openSUSE:Factory".to_string(),
                version,
            }],
        )
        .expect("table renders");
        assert_eq!(
            payload["versions"][0]["version"].as_str(),
            Some("1.0\u{202e}2.0")
        );
        assert!(text.contains("1.0\u{2026}2.0"));
        assert!(!text.contains('\u{202e}'));
    }

    #[test]
    fn published_version_result_carries_the_rows() {
        let CommandOutput { payload, text, .. } = published_version_result(
            "openSUSE:Tumbleweed",
            "standard",
            "bash",
            "x86_64",
            vec![PublishedVersion {
                project: "openSUSE:Tumbleweed".to_string(),
                repository: "dod".to_string(),
                arch: "x86_64".to_string(),
                epoch: None,
                version: "5.3.20".to_string(),
                release: "11.1".to_string(),
                filename: Some("bash-5.3.20-11.1.x86_64.rpm".to_string()),
                source: crate::obs::PublishedVersionSource::RepositoryMetadata,
            }],
        )
        .expect("table renders");
        assert_eq!(payload["project"], "openSUSE:Tumbleweed");
        assert_eq!(payload["repository"], "standard");
        assert_eq!(payload["package"], "bash");
        assert_eq!(payload["arch"], "x86_64");
        assert_eq!(payload["versions"][0]["repository"], "dod");
        assert_eq!(payload["versions"][0]["version"], "5.3.20");
        assert_eq!(payload["versions"][0]["release"], "11.1");
        assert_eq!(payload["versions"][0]["epoch"], Value::Null);
        assert_eq!(payload["versions"][0]["source"], "repository-metadata");
        assert_eq!(
            text,
            "project: openSUSE:Tumbleweed repository: standard package: bash\nproject             repository arch   version release source\nopenSUSE:Tumbleweed dod        x86_64 5.3.20  11.1    repository-metadata"
        );
    }

    #[test]
    fn published_version_result_reports_no_version() {
        let CommandOutput { payload, text, .. } = published_version_result(
            "openSUSE:Tumbleweed",
            "standard",
            "nosuchpkg",
            "x86_64",
            Vec::new(),
        )
        .expect("empty result renders");
        assert_eq!(payload["versions"], json!([]));
        assert_eq!(
            text,
            "project: openSUSE:Tumbleweed repository: standard package: nosuchpkg\nno published version"
        );
    }

    #[test]
    fn apply_exact_keeps_only_exact_names() {
        let packages = vec![
            PackageMatch {
                name: "vim".to_string(),
                project: "openSUSE:Factory".to_string(),
                title: None,
                description: None,
            },
            PackageMatch {
                name: "vim-data".to_string(),
                project: "openSUSE:Factory".to_string(),
                title: None,
                description: None,
            },
        ];
        let kept = apply_exact(packages.clone(), "vim", false, |m| m.name.as_str());
        assert_eq!(kept.len(), 2);
        let kept = apply_exact(packages, "vim", true, |m| m.name.as_str());
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].name, "vim");
        let projects = vec![ProjectMatch {
            name: "openSUSE:Factory".to_string(),
            title: None,
            description: None,
        }];
        let kept = apply_exact(projects, "openSUSE", true, |m| m.name.as_str());
        assert!(kept.is_empty());
    }

    #[test]
    fn search_projects_renders_non_empty_table() {
        let matches = vec![ProjectMatch {
            name: "openSUSE:Factory".to_string(),
            title: Some("Factory".to_string()),
            description: Some("A very long description".to_string()),
        }];
        let text = render_project_matches("openSUSE", &matches).expect("table renders");
        assert!(text.contains("openSUSE:Factory"));
        assert!(text.contains("Factory"));
        assert!(!text.contains("A very long description"));
    }

    #[test]
    fn whois_renders_without_realname() {
        let person = Person {
            login: "alice".to_string(),
            email: Some("alice@example.com".to_string()),
            realname: None,
            state: "confirmed".to_string(),
        };
        let text = render_person(&person);
        assert!(text.contains("login: alice"));
        assert!(text.contains("email: alice@example.com"));
        assert!(!text.contains("realname:"));
        assert!(text.contains("state: confirmed"));
        assert_eq!(person_json(&person)["realname"], Value::Null);
    }

    #[test]
    fn owners_render_package_none_as_dash() {
        let owners = vec![Owner {
            root_project: "openSUSE:Factory".to_string(),
            project: "openSUSE:Factory".to_string(),
            package: None,
            persons: vec![],
            groups: vec![],
        }];
        let payload = json!({
            "owners": owners.iter().map(owner_json).collect::<Vec<_>>(),
        });
        assert_eq!(payload["owners"][0]["package"], Value::Null);
        let text = render_owners(&owners, false);
        assert!(text.contains("openSUSE:Factory openSUSE:Factory -:"));
        assert!(text.contains("persons: -"));
        assert!(text.contains("groups: -"));
    }

    #[test]
    fn revision_patch_rev_one_has_no_previous_revision() {
        assert_eq!(
            render_revision_patch(&RevisionPatch {
                rev: 1,
                files: vec![]
            }),
            "revision 1 has no previous revision to diff against"
        );
        assert_eq!(
            render_revision_patch(&RevisionPatch {
                rev: 5,
                files: vec![]
            }),
            "no changes in revision 5"
        );
    }

    #[test]
    fn repo_add_result_line_carries_arch_and_paths() {
        let arch = vec!["x86_64".to_string(), "aarch64".to_string()];
        let paths = vec![("openSUSE:Factory".to_string(), "standard".to_string())];
        assert_eq!(
            repo_add_result_line(
                "standard",
                "P",
                &arch,
                &paths,
                false,
                true,
                AddRepositoryOutcome::Unchanged
            ),
            "dry-run: would add repository standard to project P (arch: x86_64, aarch64; paths: openSUSE:Factory/standard)"
        );
        assert_eq!(
            repo_add_result_line(
                "standard",
                "P",
                &arch,
                &paths,
                false,
                false,
                AddRepositoryOutcome::Added
            ),
            "added repository standard to project P (arch: x86_64, aarch64; paths: openSUSE:Factory/standard)"
        );
        // Already present reads as such, never as an add — the
        // concurrent-success path returns `Unchanged` with the JSON
        // saying `changed: false`. With publishing disabled the
        // suffix reads the same way as on the added line.
        assert_eq!(
            repo_add_result_line(
                "standard",
                "P",
                &arch,
                &paths,
                false,
                false,
                AddRepositoryOutcome::Unchanged
            ),
            "repository standard already present in project P with the same definition (arch: x86_64, aarch64; paths: openSUSE:Factory/standard)"
        );
        assert_eq!(
            repo_add_result_line(
                "standard",
                "P",
                &arch,
                &paths,
                true,
                false,
                AddRepositoryOutcome::Unchanged
            ),
            "repository standard already present in project P with the same definition (arch: x86_64, aarch64; paths: openSUSE:Factory/standard) (publish disabled)"
        );
        // A retry that only wrote the publish-disable entry says so:
        // the repository was not added, but the entry was written, so
        // the line differs from the unchanged one and agrees with the
        // JSON `changed: true`.
        assert_eq!(
            repo_add_result_line(
                "standard",
                "P",
                &arch,
                &paths,
                true,
                false,
                AddRepositoryOutcome::PublishDisabled
            ),
            "repository standard already present in project P with the same definition (arch: x86_64, aarch64; paths: openSUSE:Factory/standard) (publish disabled); publish-disable entry written"
        );
    }

    #[test]
    fn repo_add_publish_disabled_line_differs_from_unchanged() {
        let arch = vec!["x86_64".to_string()];
        let paths = vec![("openSUSE:Factory".to_string(), "standard".to_string())];
        let disabled = repo_add_result_line(
            "standard",
            "P",
            &arch,
            &paths,
            true,
            false,
            AddRepositoryOutcome::PublishDisabled,
        );
        let unchanged = repo_add_result_line(
            "standard",
            "P",
            &arch,
            &paths,
            true,
            false,
            AddRepositoryOutcome::Unchanged,
        );
        // The two outcomes share the repository and the publish state
        // but differ in what changed: only the retry that wrote the
        // entry says so, matching the JSON `changed` flag.
        assert_ne!(disabled, unchanged);
        assert!(disabled.contains("publish-disable entry written"));
        assert!(!unchanged.contains("written"));
    }

    #[test]
    fn repo_add_result_line_marks_publish_disabled_on_live_line_only() {
        let arch = vec!["x86_64".to_string()];
        let paths = vec![("openSUSE:Factory".to_string(), "standard".to_string())];
        assert_eq!(
            repo_add_result_line(
                "standard",
                "P",
                &arch,
                &paths,
                true,
                false,
                AddRepositoryOutcome::Added
            ),
            "added repository standard to project P (arch: x86_64; paths: openSUSE:Factory/standard) (publish disabled)"
        );
        // The dry-run result line carries no suffix: the plan names it.
        assert_eq!(
            repo_add_result_line(
                "standard",
                "P",
                &arch,
                &paths,
                true,
                true,
                AddRepositoryOutcome::Unchanged
            ),
            "dry-run: would add repository standard to project P (arch: x86_64; paths: openSUSE:Factory/standard)"
        );
    }

    #[test]
    fn repo_add_result_line_omits_empty_segments() {
        let no_arch: Vec<String> = Vec::new();
        let paths = vec![("openSUSE:Factory".to_string(), "standard".to_string())];
        assert_eq!(
            repo_add_result_line(
                "standard",
                "P",
                &no_arch,
                &paths,
                false,
                false,
                AddRepositoryOutcome::Added
            ),
            "added repository standard to project P (paths: openSUSE:Factory/standard)"
        );
        let arch = vec!["x86_64".to_string()];
        let no_paths: Vec<(String, String)> = Vec::new();
        assert_eq!(
            repo_add_result_line(
                "standard",
                "P",
                &arch,
                &no_paths,
                false,
                false,
                AddRepositoryOutcome::Added
            ),
            "added repository standard to project P (arch: x86_64)"
        );
        assert_eq!(
            repo_add_result_line(
                "standard",
                "P",
                &no_arch,
                &no_paths,
                false,
                false,
                AddRepositoryOutcome::Added
            ),
            "added repository standard to project P"
        );
        assert_eq!(
            repo_add_result_line(
                "standard",
                "P",
                &no_arch,
                &no_paths,
                true,
                false,
                AddRepositoryOutcome::Added
            ),
            "added repository standard to project P (publish disabled)"
        );
        assert_eq!(
            repo_add_result_line(
                "standard",
                "P",
                &no_arch,
                &no_paths,
                false,
                false,
                AddRepositoryOutcome::Unchanged
            ),
            "repository standard already present in project P with the same definition"
        );
    }

    /// The design doc's worked example for `list-files`, pinned
    /// literally: the `NAME SIZE MTIME` table under the coordinate
    /// header, `-` for an unknown size or mtime.
    #[test]
    fn list_files_text_is_the_design_table() {
        let files = vec![
            SourceFile {
                name: "vim.spec".to_string(),
                size: Some(1234),
                mtime: Some(1_700_000_000),
                md5: Some("deadbeef".to_string()),
            },
            SourceFile {
                name: "README".to_string(),
                size: None,
                mtime: None,
                md5: None,
            },
        ];
        let text = with_header(
            "project: openSUSE:Factory package: vim",
            render_source_files(&files).expect("table renders"),
        );
        assert_eq!(
            text,
            "project: openSUSE:Factory package: vim\nNAME     SIZE MTIME\nvim.spec 1234 1700000000\nREADME   -    -"
        );
    }

    #[test]
    fn package_log_text_is_a_table() {
        let entries = vec![HistoryEntry {
            rev: 3,
            vrev: 3,
            srcmd5: Some("abcd1234".to_string()),
            version: Some("9.1".to_string()),
            time: Some(1_700_000_000),
            user: Some("alice".to_string()),
            comment: Some("Fix a long-standing bug in the parser".to_string()),
            request_id: Some("123456".to_string()),
        }];
        let text = with_header(
            "project: openSUSE:Factory package: vim",
            render_history(&entries).expect("table renders"),
        );
        let mut lines = text.lines();
        assert_eq!(
            lines.next().unwrap(),
            "project: openSUSE:Factory package: vim"
        );
        assert_eq!(
            lines.next().unwrap(),
            "REV VREV VERSION TIME       USER  REQUEST"
        );
        assert_eq!(
            lines.next().unwrap(),
            "3   3    9.1     1700000000 alice 123456"
        );
        assert!(lines.next().is_none());
    }

    /// The agreement test: every id, name, and revision the JSON
    /// payload carries appears in the text rendering, except the
    /// documented omissions (md5, srcmd5, comments; descriptions
    /// only in search tables).
    #[test]
    fn text_carries_every_identifying_field() {
        let meta = sample_project_meta();
        let payload = project_meta_json(&meta);
        let text = render_project_meta(&meta);
        for field in [
            "openSUSE:Factory",
            "Factory",
            "The rolling distribution",
            "url: https://www.opensuse.org",
            "alice",
            "maintainer",
            "standard",
            "x86_64",
            "aarch64",
        ] {
            assert!(
                text.contains(field),
                "project meta text misses {field}:\n{text}"
            );
        }
        assert_eq!(payload["repositories"][0]["name"], "standard");

        let package_meta = PackageMeta {
            name: "vim".to_string(),
            project: "openSUSE:Factory".to_string(),
            title: Some("Vi IMproved".to_string()),
            description: Some("A very long description".to_string()),
            url: Some("https://www.vim.org".to_string()),
            scmsync: None,
            releasename: Some("vim".to_string()),
            devel: Some(("editors".to_string(), "vim".to_string())),
            persons: vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            groups: vec![],
            build: vec![],
        };
        let text = render_package_meta(&package_meta);
        for field in [
            "vim",
            "openSUSE:Factory",
            "Vi IMproved",
            "A very long description",
            "https://www.vim.org",
            "editors/vim",
            "alice (maintainer)",
        ] {
            assert!(
                text.contains(field),
                "package meta text misses {field}:\n{text}"
            );
        }

        let owners = vec![Owner {
            root_project: "openSUSE:Factory".to_string(),
            project: "openSUSE:Factory".to_string(),
            package: Some("vim".to_string()),
            persons: vec![NamedRole {
                name: "alice".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }],
            groups: vec![NamedRole {
                name: "editors".to_string(),
                role: "bugowner".to_string(),
                email: None,
                realname: None,
            }],
        }];
        let text = render_owners(&owners, false);
        for field in [
            "openSUSE:Factory",
            "vim",
            "alice (maintainer)",
            "editors (bugowner)",
        ] {
            assert!(text.contains(field), "owners text misses {field}:\n{text}");
        }
        assert_eq!(owner_json(&owners[0])["package"], "vim");

        let matches = vec![PackageMatch {
            name: "vim".to_string(),
            project: "openSUSE:Factory".to_string(),
            title: Some("Vi IMproved".to_string()),
            description: Some("A very long description".to_string()),
        }];
        let text = render_package_matches("vim", &matches).expect("table renders");
        for field in ["vim", "openSUSE:Factory", "Vi IMproved"] {
            assert!(text.contains(field), "search text misses {field}:\n{text}");
        }
        assert!(!text.contains("A very long description"));
    }

    #[test]
    fn old_message_spelling_still_parses() {
        match parse(&[
            "geectl",
            "remote",
            "delete-package",
            "P",
            "K",
            "--message",
            "gone",
        ]) {
            RemoteCommand::DeletePackage { message, .. } => {
                assert_eq!(message.as_deref(), Some("gone"));
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse(&["geectl", "remote", "lock", "P", "--message", "freeze"]) {
            RemoteCommand::Lock { message, .. } => {
                assert_eq!(message.as_deref(), Some("freeze"));
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse(&["geectl", "remote", "unlock", "P", "--message", "done"]) {
            RemoteCommand::Unlock { message, .. } => assert_eq!(message, "done"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    fn convert_clients<'a>(http: &'a FakeHttp) -> (ObsClient<'a>, GiteaClient<'a>) {
        let obs = ObsClient::with_credentials(http, basic_credentials()).unwrap();
        let gitea = GiteaClient::with_base(
            http,
            "https://example.com",
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        (obs, gitea)
    }

    #[test]
    fn convert_to_gitea_parses() {
        let parsed = parse(&[
            "geectl",
            "remote",
            "convert-to-gitea",
            "home:alice",
            "foo",
            "--repo",
            "bar",
            "--branch",
            "dev",
            "--description",
            "A test repo",
            "--private",
            "--org",
            "pool",
            "--gitea-instance",
            "alt",
            "--scmsync-base",
            "http://geectl-gitea-live:3000",
            "--force",
        ]);
        assert!(matches!(
            parsed,
            RemoteCommand::ConvertToGitea {
                project,
                package,
                repo: Some(ref repo),
                org: Some(ref org),
                branch: Some(ref branch),
                description: Some(ref description),
                private: true,
                gitea_instance: Some(ref instance),
                scmsync_base: Some(ref base),
                force: true,
            } if project == "home:alice"
                && package == "foo"
                && repo == "bar"
                && org == "pool"
                && branch == "dev"
                && description == "A test repo"
                && instance == "alt"
                && base == "http://geectl-gitea-live:3000"
        ));
        let parsed = parse(&["geectl", "remote", "convert-to-gitea", "home:alice", "foo"]);
        assert!(matches!(
            parsed,
            RemoteCommand::ConvertToGitea {
                repo: None,
                branch: None,
                description: None,
                private: false,
                gitea_instance: None,
                scmsync_base: None,
                force: false,
                ..
            }
        ));
    }

    #[test]
    fn convert_to_gitea_dry_run_records_the_plan_and_reads_nothing() {
        let http = FakeHttp::new();
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(true);
        let CommandOutput { payload, text, .. } = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap();
        assert_eq!(payload["project"], "home:alice");
        assert_eq!(payload["package"], "foo");
        assert_eq!(payload["git_backed"], false);
        assert_eq!(payload["repo"], "foo");
        assert_eq!(payload["branch"], "main");
        assert_eq!(payload["head"], Value::Null);
        assert_eq!(payload["scmsync_url"], Value::Null);
        assert_eq!(payload["sync_lag_secs"], Value::Null);
        assert_eq!(payload["dry_run"], true);
        let plan = payload["plan"].as_array().unwrap();
        assert_eq!(plan.len(), 5);
        assert_eq!(
            plan[0].as_str().unwrap(),
            "[dry-run] would: create Gitea repository foo under the token owner's account (public; default branch main) (unverified: dry-run does not check the name is free)"
        );
        assert_eq!(
            plan[1].as_str().unwrap(),
            "[dry-run] would: download the source files of home:alice/foo"
        );
        assert_eq!(
            plan[2].as_str().unwrap(),
            "[dry-run] would: commit the source to branch main and push it to the new repository"
        );
        assert_eq!(
            plan[3].as_str().unwrap(),
            "[dry-run] would: set the package scmsync of home:alice/foo to the new repository foo#main"
        );
        assert_eq!(
            plan[4].as_str().unwrap(),
            "[dry-run] would: wait for the OBS sync to land"
        );
        assert!(text.contains(
            "dry-run: would convert package foo in project home:alice to git-backed foo (branch main)"
        ));
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn convert_to_gitea_dry_run_with_org_names_the_org_repo() {
        let http = FakeHttp::new();
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(true);
        let CommandOutput { payload, text, .. } = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            Some("pool"),
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap();
        assert_eq!(payload["repo"], "pool/foo");
        assert_eq!(payload["branch"], "main");
        assert_eq!(payload["team"], "foo-maintainers");
        assert!(payload["members"].as_array().unwrap().is_empty());
        let plan = payload["plan"].as_array().unwrap();
        assert_eq!(plan.len(), 7);
        assert_eq!(
            plan[0].as_str().unwrap(),
            "[dry-run] would: create Gitea repository pool/foo (public; default branch main) (unverified: dry-run does not check the name is free)"
        );
        assert_eq!(
            plan[1].as_str().unwrap(),
            "[dry-run] would: create team foo-maintainers in organization pool with write access to the new repository (unverified: dry-run does not check the name is free)"
        );
        assert_eq!(
            plan[2].as_str().unwrap(),
            "[dry-run] would: copy the maintainers of home:alice/foo into team foo-maintainers"
        );
        assert_eq!(
            plan[5].as_str().unwrap(),
            "[dry-run] would: set the package scmsync of home:alice/foo to the new repository pool/foo#main"
        );
        assert!(text.contains(
            "dry-run: would convert package foo in project home:alice to git-backed pool/foo (branch main), team foo-maintainers"
        ));
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn convert_to_gitea_push_and_wire_refuses_a_userinfo_clone_url_without_echoing_it() {
        // The ?/#, off-host and userinfo refusals in the
        // push-and-wire path echo the clone URL: a userinfo URL
        // must never leak its password into the diagnostic. All
        // three refusals fire before any HTTP or git call, so no
        // fixture is needed. The third case is the --scmsync-base
        // arm: the base rebuilds the wire, but the push wires the
        // clone URL verbatim into `git remote add origin`.
        let http = FakeHttp::new();
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        for (clone_url, base, expected) in [
            (
                "https://user:pass@example.com/pool/foo.git?trackingbranch=main",
                None,
                "unexpected Gitea clone URL",
            ),
            (
                "https://user:pass@other.example.com/pool/foo.git",
                None,
                "on another host",
            ),
            (
                "https://user:pass@example.com/pool/foo.git",
                Some("http://geectl-gitea-live:3000"),
                "userinfo",
            ),
        ] {
            let err = convert_to_gitea_push_and_wire(
                &obs,
                &gitea,
                "home:alice",
                "foo",
                "main",
                clone_url,
                base,
                &SecretValue::from("token"),
                Path::new("/nonexistent"),
                false,
                &dry_run,
            )
            .unwrap_err();
            let text = err.to_string();
            assert!(
                !text.contains("user:pass") && !text.contains("pass@"),
                "a userinfo clone URL must never leak its password; url: {clone_url}; error: {text}"
            );
            assert!(
                text.contains(expected),
                "the refusal names the problem; error: {text}"
            );
        }
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn convert_to_gitea_dry_run_with_scmsync_base_names_the_fetch_base() {
        let http = FakeHttp::new();
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(true);
        let CommandOutput { payload, .. } = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            None,
            None,
            None,
            Some("http://geectl-gitea-live:3000"),
            false,
            false,
            &dry_run,
        )
        .unwrap();
        let plan = payload["plan"].as_array().unwrap();
        assert_eq!(plan.len(), 6);
        assert_eq!(
            plan[4].as_str().unwrap(),
            "[dry-run] would: the OBS backend fetches the scmsync repo from http://geectl-gitea-live:3000"
        );
        assert_eq!(
            plan[5].as_str().unwrap(),
            "[dry-run] would: wait for the OBS sync to land"
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn convert_to_gitea_refuses_an_invalid_scmsync_base_before_any_read() {
        let http = FakeHttp::new();
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            None,
            None,
            None,
            Some("http://geectl-gitea-live:3000/extra"),
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("scmsync base URL"),
            "an invalid base must be refused naming it; error: {err}"
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn convert_to_gitea_org_precheck_uses_the_org_owner() {
        // With an org the pre-check reads the repo under the org,
        // not under the token owner: no whoami read happens, and
        // an existing org repo is refused naming the org.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\"><title>Foo</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://example.com/api/v1/repos/pool/foo",
                "{\"owner\": {\"login\": \"pool\"}, \"name\": \"foo\", \"full_name\": \"pool/foo\", \"default_branch\": \"main\", \"private\": false, \"clone_url\": \"https://example.com/pool/foo.git\", \"ssh_url\": \"git@example.com:pool/foo.git\"}",
            );
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            Some("pool"),
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("pool/foo"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("already exists"),
            "unexpected error: {err}"
        );
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.contains("/api/v1/user")),
            "the org pre-check must not read the token owner"
        );
    }

    fn org_team_json(id: i64, name: &str, permission: &str) -> String {
        org_team_json_units(id, name, permission, "{}")
    }

    fn org_team_json_units(id: i64, name: &str, permission: &str, units_map: &str) -> String {
        org_team_json_full(id, name, permission, units_map, false, false)
    }

    fn org_team_json_full(
        id: i64,
        name: &str,
        permission: &str,
        units_map: &str,
        includes_all_repositories: bool,
        can_create_org_repo: bool,
    ) -> String {
        format!(
            r#"{{"id": {id}, "name": "{name}", "description": "", "organization": {{"name": "pool"}}, "permission": "{permission}", "units": [], "units_map": {units_map}, "includes_all_repositories": {includes_all_repositories}, "can_create_org_repo": {can_create_org_repo}}}"#
        )
    }

    fn org_team_list_json(teams: &[String]) -> String {
        format!("[{}]", teams.join(","))
    }

    fn org_member_list_json(logins: &[&str]) -> String {
        let items: Vec<String> = logins
            .iter()
            .map(|l| format!(r#"{{"login": "{l}"}}"#))
            .collect();
        format!("[{}]", items.join(","))
    }

    fn org_user_json(login: &str) -> String {
        format!(r#"{{"login": "{login}", "full_name": "{login}", "email": "{login}@example.com"}}"#)
    }

    fn org_json(login: &str) -> String {
        format!(r#"{{"id": 4, "name": "{login}", "full_name": "{login}", "username": "{login}"}}"#)
    }

    fn org_repo_json(owner: &str, name: &str, clone_url: &str) -> String {
        format!(
            r#"{{"owner": {{"login": "{owner}"}}, "name": "{name}", "full_name": "{owner}/{name}", "default_branch": "main", "private": false, "clone_url": "{clone_url}", "ssh_url": "git@example.com:{owner}/{name}.git"}}"#
        )
    }

    fn org_created_team_json(id: i64, name: &str) -> String {
        let units = [
            "repo.code",
            "repo.issues",
            "repo.ext_issues",
            "repo.pulls",
            "repo.releases",
            "repo.wiki",
            "repo.ext_wiki",
            "repo.projects",
            "repo.packages",
            "repo.actions",
        ];
        let units_json: Vec<String> = units.iter().map(|u| format!("\"{u}\"")).collect();
        let units_map_json: Vec<String> = units
            .iter()
            .map(|u| format!("\"{u}\": \"write\""))
            .collect();
        format!(
            r#"{{"id": {id}, "name": "{name}", "description": "", "organization": {{"name": "pool"}}, "permission": "none", "units": [{}], "units_map": {{{}}}, "includes_all_repositories": false, "can_create_org_repo": false}}"#,
            units_json.join(","),
            units_map_json.join(",")
        )
    }

    const CONVERT_OWNERS_FIXTURE: &str = "<collection matches=\"1\">\
        <owner rootproject=\"home:alice\" project=\"home:alice\" package=\"foo\">\
        <person name=\"alice\" role=\"maintainer\"/>\
        <person name=\"bob\" role=\"maintainer\"/>\
        <group name=\"factory-maintainers\" role=\"maintainer\"/>\
        </owner>\
        </collection>";

    const CONVERT_OWNERS_NO_MAINTAINERS_FIXTURE: &str = "<collection matches=\"1\">\
        <owner rootproject=\"home:alice\" project=\"home:alice\" package=\"foo\">\
        <person name=\"alice\" role=\"bugowner\"/>\
        </owner>\
        </collection>";

    const CONVERT_PERSON_ALICE: &str = "<person><login>alice</login><email>alice@example.com</email><state>confirmed</state></person>";
    const CONVERT_PERSON_BOB: &str =
        "<person><login>bob</login><email>bob@example.com</email><state>confirmed</state></person>";
    const CONVERT_GROUP_FIXTURE: &str = "<group><title>Factory Maintainers</title>\
        <person userid=\"alice\"/><person userid=\"carol\"/></group>";

    const CONVERT_OWNERS_INVALID_FIXTURE: &str = "<collection matches=\"1\">\
        <owner rootproject=\"home:alice\" project=\"home:alice\" package=\"foo\">\
        <person name=\"alice\" role=\"maintainer\"/>\
        <person name=\"bob\" role=\"maintainer\"/>\
        <person name=\"carol\" role=\"maintainer\"/>\
        <group name=\"factory-maintainers\" role=\"maintainer\"/>\
        </owner>\
        </collection>";

    const CONVERT_PERSON_CAROL: &str = "<person><login>carol</login><email>carol@example.com</email><state>confirmed</state></person>";

    const CONVERT_GROUP_INVALID_FIXTURE: &str = "<group><title>Factory Maintainers</title>\
        <person userid=\"alice\"/><person userid=\"al ice\"/></group>";

    const CONVERT_OWNERS_CASE_FIXTURE: &str = "<collection matches=\"1\">\
        <owner rootproject=\"home:alice\" project=\"home:alice\" package=\"foo\">\
        <person name=\"Alice\" role=\"maintainer\"/>\
        <group name=\"factory-maintainers\" role=\"maintainer\"/>\
        </owner>\
        </collection>";

    const CONVERT_PERSON_ALICE_UPPER: &str = "<person><login>Alice</login><email>alice@example.com</email><state>confirmed</state></person>";

    const CONVERT_GROUP_CASE_FIXTURE: &str = "<group><title>Factory Maintainers</title>\
        <person userid=\"alice\"/></group>";

    fn convert_org_base_http() -> FakeHttp {
        FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\"><title>Foo</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://example.com/api/v1/repos/pool/foo",
                ErrorKind::NotFound,
            )
    }

    fn convert_org_http() -> FakeHttp {
        convert_org_base_http()
            .with_get("https://example.com/api/v1/orgs/pool", &org_json("pool"))
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[org_team_json(1, "Owners", "owner")]),
            )
            .with_get("https://example.com/api/v1/user", &org_user_json("alice"))
            .with_get(
                "https://example.com/api/v1/teams/1/members?page=1&limit=50",
                &org_member_list_json(&["alice"]),
            )
            .with_get(
                "https://api.opensuse.org/search/owner?project=home%3Aalice&package=foo",
                CONVERT_OWNERS_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/person/alice",
                CONVERT_PERSON_ALICE,
            )
            .with_get("https://api.opensuse.org/person/bob", CONVERT_PERSON_BOB)
            .with_get(
                "https://api.opensuse.org/group/factory-maintainers",
                CONVERT_GROUP_FIXTURE,
            )
            .with_get(
                "https://example.com/api/v1/users/alice",
                &org_user_json("alice"),
            )
            .with_get(
                "https://example.com/api/v1/users/bob",
                &org_user_json("bob"),
            )
            .with_get(
                "https://example.com/api/v1/users/carol",
                &org_user_json("carol"),
            )
    }

    #[test]
    fn convert_to_gitea_org_precheck_refuses_a_missing_org() {
        let http = convert_org_base_http()
            .with_get_error("https://example.com/api/v1/orgs/pool", ErrorKind::NotFound);
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            Some("pool"),
            None,
            None,
            None,
            false,
            true,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("does not exist"),
            "unexpected error: {err}"
        );
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn convert_to_gitea_org_precheck_refuses_a_reused_team_without_a_write_grant() {
        // The grant check runs in the pre-check, before any side
        // effect: no repo is created for a team that cannot hold
        // the maintainers.
        let http = convert_org_base_http()
            .with_get("https://example.com/api/v1/orgs/pool", &org_json("pool"))
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[
                    org_team_json(1, "Owners", "owner"),
                    org_team_json_units(7, "foo-maintainers", "none", r#"{"repo.code": "read"}"#),
                ]),
            )
            .with_get("https://example.com/api/v1/user", &org_user_json("alice"))
            .with_get(
                "https://example.com/api/v1/teams/1/members?page=1&limit=50",
                &org_member_list_json(&["alice"]),
            );
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            Some("pool"),
            None,
            None,
            None,
            false,
            true,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("grants only read access to the repository code"),
            "unexpected error: {err}"
        );
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn convert_to_gitea_org_precheck_refuses_a_non_member() {
        let http = convert_org_base_http()
            .with_get("https://example.com/api/v1/orgs/pool", &org_json("pool"))
            .with_get_error(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                ErrorKind::AuthFailed,
            );
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            Some("pool"),
            None,
            None,
            None,
            false,
            true,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            err.to_string().contains("not a member"),
            "unexpected error: {err}"
        );
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn convert_to_gitea_org_precheck_refuses_a_member_who_is_not_an_owner() {
        let http = convert_org_base_http()
            .with_get("https://example.com/api/v1/orgs/pool", &org_json("pool"))
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[org_team_json(1, "Owners", "owner")]),
            )
            .with_get("https://example.com/api/v1/user", &org_user_json("alice"))
            .with_get(
                "https://example.com/api/v1/teams/1/members?page=1&limit=50",
                &org_member_list_json(&["mallory"]),
            );
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            Some("pool"),
            None,
            None,
            None,
            false,
            true,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("not an owner"),
            "unexpected error: {err}"
        );
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn convert_to_gitea_org_precheck_refuses_without_force() {
        let http = convert_org_base_http();
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            Some("pool"),
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("pass --force to confirm"),
            "unexpected error: {err}"
        );
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn convert_org_precheck_resolves_the_team_and_members() {
        let http = convert_org_http();
        let (obs, gitea) = convert_clients(&http);
        let setup =
            convert_org_precheck(&obs, &gitea, "pool", "home:alice", "foo", "foo", true).unwrap();
        assert_eq!(setup.team, "foo-maintainers");
        // alice is both a person maintainer and a group member:
        // resolved once.
        assert_eq!(setup.members, vec!["alice", "bob", "carol"]);
    }

    #[test]
    fn convert_org_precheck_refuses_an_unmapped_maintainer() {
        let http = convert_org_base_http()
            .with_get("https://example.com/api/v1/orgs/pool", &org_json("pool"))
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[org_team_json(1, "Owners", "owner")]),
            )
            .with_get("https://example.com/api/v1/user", &org_user_json("alice"))
            .with_get(
                "https://example.com/api/v1/teams/1/members?page=1&limit=50",
                &org_member_list_json(&["alice"]),
            )
            .with_get(
                "https://api.opensuse.org/search/owner?project=home%3Aalice&package=foo",
                CONVERT_OWNERS_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/person/alice",
                CONVERT_PERSON_ALICE,
            )
            .with_get("https://api.opensuse.org/person/bob", CONVERT_PERSON_BOB)
            .with_get(
                "https://api.opensuse.org/group/factory-maintainers",
                CONVERT_GROUP_FIXTURE,
            )
            .with_get(
                "https://example.com/api/v1/users/alice",
                &org_user_json("alice"),
            )
            .with_get(
                "https://example.com/api/v1/users/bob",
                &org_user_json("bob"),
            )
            .with_get_error(
                "https://example.com/api/v1/users/carol",
                ErrorKind::NotFound,
            );
        let (obs, gitea) = convert_clients(&http);
        let err = convert_org_precheck(&obs, &gitea, "pool", "home:alice", "foo", "foo", true)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("no Gitea account for carol"),
            "unexpected error: {err}"
        );
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn convert_org_precheck_refuses_a_package_with_no_maintainers() {
        let http = convert_org_base_http()
            .with_get("https://example.com/api/v1/orgs/pool", &org_json("pool"))
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[org_team_json(1, "Owners", "owner")]),
            )
            .with_get("https://example.com/api/v1/user", &org_user_json("alice"))
            .with_get(
                "https://example.com/api/v1/teams/1/members?page=1&limit=50",
                &org_member_list_json(&["alice"]),
            )
            .with_get(
                "https://api.opensuse.org/search/owner?project=home%3Aalice&package=foo",
                CONVERT_OWNERS_NO_MAINTAINERS_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/person/alice",
                CONVERT_PERSON_ALICE,
            );
        let (obs, gitea) = convert_clients(&http);
        let err = convert_org_precheck(&obs, &gitea, "pool", "home:alice", "foo", "foo", true)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("no OBS maintainers"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn convert_org_team_setup_creates_the_team_and_adds_the_repo_and_members() {
        let http = FakeHttp::new()
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[org_team_json(1, "Owners", "owner")]),
            )
            .with_post(
                "https://example.com/api/v1/orgs/pool/teams",
                &org_created_team_json(7, "foo-maintainers"),
            )
            .with_put("https://example.com/api/v1/teams/7/repos/pool/foo", "")
            .with_get(
                "https://example.com/api/v1/teams/7/repos/pool/foo",
                &org_repo_json("pool", "foo", "https://example.com/pool/foo.git"),
            )
            .with_get(
                "https://example.com/api/v1/teams/7/members?page=1&limit=50",
                "[]",
            )
            .with_put("https://example.com/api/v1/teams/7/members/alice", "")
            .with_get(
                "https://example.com/api/v1/teams/7/members/alice",
                r#"{"login": "alice"}"#,
            )
            .with_put("https://example.com/api/v1/teams/7/members/bob", "")
            .with_get(
                "https://example.com/api/v1/teams/7/members/bob",
                r#"{"login": "bob"}"#,
            );
        let (_, gitea) = convert_clients(&http);
        let setup = ConvertOrgSetup {
            team: "foo-maintainers".to_string(),
            members: vec!["alice".to_string(), "bob".to_string()],
        };
        let (team_id, created, members) =
            convert_org_team_setup(&gitea, "pool", "foo", &setup, true, &DryRun::new(false))
                .unwrap();
        assert_eq!(team_id, 7);
        assert!(created);
        assert_eq!(members, vec!["alice".to_string(), "bob".to_string()]);
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(http.put_calls().len(), 3);
    }

    #[test]
    fn convert_org_team_setup_reuses_the_team_and_adds_only_missing_members() {
        let http = FakeHttp::new()
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[
                    org_team_json(1, "Owners", "owner"),
                    org_team_json_units(7, "foo-maintainers", "none", r#"{"repo.code": "write"}"#),
                ]),
            )
            .with_put("https://example.com/api/v1/teams/7/repos/pool/foo", "")
            .with_get(
                "https://example.com/api/v1/teams/7/repos/pool/foo",
                &org_repo_json("pool", "foo", "https://example.com/pool/foo.git"),
            )
            .with_get(
                "https://example.com/api/v1/teams/7/members?page=1&limit=50",
                &org_member_list_json(&["alice"]),
            )
            .with_put("https://example.com/api/v1/teams/7/members/bob", "")
            .with_get(
                "https://example.com/api/v1/teams/7/members/bob",
                r#"{"login": "bob"}"#,
            );
        let (_, gitea) = convert_clients(&http);
        let setup = ConvertOrgSetup {
            team: "foo-maintainers".to_string(),
            members: vec!["alice".to_string(), "bob".to_string()],
        };
        let (team_id, created, members) =
            convert_org_team_setup(&gitea, "pool", "foo", &setup, true, &DryRun::new(false))
                .unwrap();
        assert_eq!(team_id, 7);
        assert!(!created);
        assert_eq!(members, vec!["alice".to_string(), "bob".to_string()]);
        assert!(http.post_calls().is_empty());
        assert_eq!(http.put_calls().len(), 2);
    }

    #[test]
    fn convert_org_team_setup_refuses_a_reused_team_without_a_write_grant() {
        let http = FakeHttp::new().with_get(
            "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
            &org_team_list_json(&[
                org_team_json(1, "Owners", "owner"),
                org_team_json_units(7, "foo-maintainers", "none", r#"{"repo.code": "read"}"#),
            ]),
        );
        let (_, gitea) = convert_clients(&http);
        let setup = ConvertOrgSetup {
            team: "foo-maintainers".to_string(),
            members: vec!["alice".to_string()],
        };
        let err = convert_org_team_setup(&gitea, "pool", "foo", &setup, true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("foo-maintainers"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string()
                .contains("grants only read access to the repository code"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("delete the repository pool/foo"),
            "unexpected error: {err}"
        );
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn convert_org_team_setup_refuses_a_reused_team_naming_no_grant() {
        // An empty units_map names no grant for the repo code, so
        // write access is not assumed.
        let http = FakeHttp::new().with_get(
            "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
            &org_team_list_json(&[
                org_team_json(1, "Owners", "owner"),
                org_team_json(7, "foo-maintainers", "none"),
            ]),
        );
        let (_, gitea) = convert_clients(&http);
        let setup = ConvertOrgSetup {
            team: "foo-maintainers".to_string(),
            members: vec!["alice".to_string()],
        };
        let err = convert_org_team_setup(&gitea, "pool", "foo", &setup, true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("names no grant for the repository code"),
            "unexpected error: {err}"
        );
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn convert_org_team_setup_attach_failure_names_the_reused_team() {
        // The repo attach fails after the team is reused: the
        // team already existed, so only the repo is deleted and
        // the re-run keeps the same --repo.
        let http = FakeHttp::new()
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[
                    org_team_json(1, "Owners", "owner"),
                    org_team_json_units(7, "foo-maintainers", "none", r#"{"repo.code": "write"}"#),
                ]),
            )
            .with_get(
                "https://example.com/api/v1/teams/7/members?page=1&limit=50",
                "[]",
            )
            .with_put_error_sequence(
                "https://example.com/api/v1/teams/7/repos/pool/foo",
                &[ErrorKind::ServerError],
            );
        let (_, gitea) = convert_clients(&http);
        let setup = ConvertOrgSetup {
            team: "foo-maintainers".to_string(),
            members: vec!["alice".to_string()],
        };
        let err = convert_org_team_setup(&gitea, "pool", "foo", &setup, true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("already existed before this run"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string()
                .contains("delete the repository and re-run with the same --repo"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string()
                .contains("a different --repo creates a second team"),
            "unexpected error: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn convert_org_team_setup_attach_failure_names_the_created_team() {
        let http = FakeHttp::new()
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[org_team_json(1, "Owners", "owner")]),
            )
            .with_post(
                "https://example.com/api/v1/orgs/pool/teams",
                &org_created_team_json(7, "foo-maintainers"),
            )
            .with_get(
                "https://example.com/api/v1/teams/7/members?page=1&limit=50",
                "[]",
            )
            .with_put_error_sequence(
                "https://example.com/api/v1/teams/7/repos/pool/foo",
                &[ErrorKind::ServerError],
            );
        let (_, gitea) = convert_clients(&http);
        let setup = ConvertOrgSetup {
            team: "foo-maintainers".to_string(),
            members: vec!["alice".to_string()],
        };
        let err = convert_org_team_setup(&gitea, "pool", "foo", &setup, true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("delete the repository and the team foo-maintainers"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string()
                .contains("delete the repository and re-run with the same --repo"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn convert_org_team_setup_refuses_a_reused_team_with_an_outsider() {
        // HIGH 1: the reused team already holds mallory, who is
        // not among the resolved maintainers. The setup refuses
        // before the repo is attached to the team: no PUT runs.
        let http = FakeHttp::new()
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[
                    org_team_json(1, "Owners", "owner"),
                    org_team_json_units(7, "foo-maintainers", "none", r#"{"repo.code": "write"}"#),
                ]),
            )
            .with_get(
                "https://example.com/api/v1/teams/7/members?page=1&limit=50",
                &org_member_list_json(&["alice", "mallory"]),
            );
        let (_, gitea) = convert_clients(&http);
        let setup = ConvertOrgSetup {
            team: "foo-maintainers".to_string(),
            members: vec!["alice".to_string(), "bob".to_string()],
        };
        let err = convert_org_team_setup(&gitea, "pool", "foo", &setup, true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("mallory"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string()
                .contains("not among the resolved maintainers"),
            "unexpected error: {err}"
        );
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn convert_org_team_setup_refuses_an_over_broad_reused_team() {
        // HIGH 2: each over-broad scope refuses — access to every
        // repo, repo creation, an admin unit grant, and an admin
        // top-level level — even though the repo-code grant reads
        // write.
        for (label, team) in [
            (
                "all repositories",
                org_team_json_full(
                    7,
                    "foo-maintainers",
                    "none",
                    r#"{"repo.code": "write"}"#,
                    true,
                    false,
                ),
            ),
            (
                "repo creation",
                org_team_json_full(
                    7,
                    "foo-maintainers",
                    "none",
                    r#"{"repo.code": "write"}"#,
                    false,
                    true,
                ),
            ),
            (
                "admin unit grant",
                org_team_json_full(
                    7,
                    "foo-maintainers",
                    "none",
                    r#"{"repo.code": "admin"}"#,
                    false,
                    false,
                ),
            ),
            (
                "admin level",
                org_team_json_full(
                    7,
                    "foo-maintainers",
                    "admin",
                    r#"{"repo.code": "write"}"#,
                    false,
                    false,
                ),
            ),
            (
                "admin on another unit",
                org_team_json_full(
                    7,
                    "foo-maintainers",
                    "none",
                    r#"{"repo.code": "write", "repo.wiki": "admin"}"#,
                    false,
                    false,
                ),
            ),
            (
                "read on another unit",
                org_team_json_full(
                    7,
                    "foo-maintainers",
                    "none",
                    r#"{"repo.code": "write", "repo.issues": "read"}"#,
                    false,
                    false,
                ),
            ),
        ] {
            let http = FakeHttp::new().with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[org_team_json(1, "Owners", "owner"), team]),
            );
            let (_, gitea) = convert_clients(&http);
            let setup = ConvertOrgSetup {
                team: "foo-maintainers".to_string(),
                members: vec!["alice".to_string()],
            };
            let err =
                convert_org_team_setup(&gitea, "pool", "foo", &setup, true, &DryRun::new(false))
                    .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "case: {label}");
            assert!(
                err.to_string()
                    .contains("cannot be reused for the conversion"),
                "case: {label}; unexpected error: {err}"
            );
            assert!(http.post_calls().is_empty(), "case: {label}");
            assert!(http.put_calls().is_empty(), "case: {label}");
        }
    }

    #[test]
    fn convert_org_team_setup_reuses_a_team_found_by_case() {
        // MEDIUM 1: the team find is case-insensitive, so a
        // same-named team in different case is reused, not
        // created a second time.
        let http = FakeHttp::new()
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[
                    org_team_json(1, "Owners", "owner"),
                    org_team_json_units(7, "FOO-maintainers", "none", r#"{"repo.code": "write"}"#),
                ]),
            )
            .with_put("https://example.com/api/v1/teams/7/repos/pool/foo", "")
            .with_get(
                "https://example.com/api/v1/teams/7/repos/pool/foo",
                &org_repo_json("pool", "foo", "https://example.com/pool/foo.git"),
            )
            .with_get(
                "https://example.com/api/v1/teams/7/members?page=1&limit=50",
                &org_member_list_json(&["alice"]),
            )
            .with_put("https://example.com/api/v1/teams/7/members/bob", "")
            .with_get(
                "https://example.com/api/v1/teams/7/members/bob",
                r#"{"login": "bob"}"#,
            );
        let (_, gitea) = convert_clients(&http);
        let setup = ConvertOrgSetup {
            team: "foo-maintainers".to_string(),
            members: vec!["alice".to_string(), "bob".to_string()],
        };
        let (team_id, created, members) =
            convert_org_team_setup(&gitea, "pool", "foo", &setup, true, &DryRun::new(false))
                .unwrap();
        assert_eq!(team_id, 7);
        assert!(!created);
        assert_eq!(members, vec!["alice".to_string(), "bob".to_string()]);
        assert!(http.post_calls().is_empty());
        assert_eq!(http.put_calls().len(), 2);
    }

    #[test]
    fn convert_org_team_setup_reports_the_server_spelling_of_members() {
        // MEDIUM 4: the returned members are the team's actual
        // membership — an existing member keeps the server's
        // spelling, and the resolved maintainers join it.
        let http = FakeHttp::new()
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[
                    org_team_json(1, "Owners", "owner"),
                    org_team_json_units(7, "foo-maintainers", "none", r#"{"repo.code": "write"}"#),
                ]),
            )
            .with_put("https://example.com/api/v1/teams/7/repos/pool/foo", "")
            .with_get(
                "https://example.com/api/v1/teams/7/repos/pool/foo",
                &org_repo_json("pool", "foo", "https://example.com/pool/foo.git"),
            )
            .with_get(
                "https://example.com/api/v1/teams/7/members?page=1&limit=50",
                &org_member_list_json(&["Alice"]),
            )
            .with_put("https://example.com/api/v1/teams/7/members/bob", "")
            .with_get(
                "https://example.com/api/v1/teams/7/members/bob",
                r#"{"login": "bob"}"#,
            );
        let (_, gitea) = convert_clients(&http);
        let setup = ConvertOrgSetup {
            team: "foo-maintainers".to_string(),
            members: vec!["alice".to_string(), "bob".to_string()],
        };
        let (_, _, members) =
            convert_org_team_setup(&gitea, "pool", "foo", &setup, true, &DryRun::new(false))
                .unwrap();
        assert_eq!(members, vec!["Alice".to_string(), "bob".to_string()]);
    }

    #[test]
    fn convert_org_team_setup_creation_failure_names_the_repo() {
        // MEDIUM 3: a team_list or team_create failure after the
        // repo is created names the repo and the recovery, not a
        // bare server error.
        let setup = ConvertOrgSetup {
            team: "foo-maintainers".to_string(),
            members: vec!["alice".to_string()],
        };
        let http = FakeHttp::new().with_get_error(
            "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
            ErrorKind::ServerError,
        );
        let (_, gitea) = convert_clients(&http);
        let err = convert_org_team_setup(&gitea, "pool", "foo", &setup, true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("pool/foo"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("delete the repository pool/foo"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("retries the team setup"),
            "unexpected error: {err}"
        );

        let http = FakeHttp::new()
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[org_team_json(1, "Owners", "owner")]),
            )
            .with_post_error(
                "https://example.com/api/v1/orgs/pool/teams",
                ErrorKind::ServerError,
            );
        let (_, gitea) = convert_clients(&http);
        let err = convert_org_team_setup(&gitea, "pool", "foo", &setup, true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("pool/foo"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("delete the repository pool/foo"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("retries the team setup"),
            "unexpected error: {err}"
        );
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn convert_org_precheck_refuses_a_reused_team_with_an_outsider() {
        // HIGH 1, pre-check half: the reused team already holds
        // mallory, who is not a maintainer of the package. The
        // refusal lands before the repo is created: no POST or
        // PUT runs.
        let http = convert_org_base_http()
            .with_get("https://example.com/api/v1/orgs/pool", &org_json("pool"))
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[
                    org_team_json(1, "Owners", "owner"),
                    org_team_json_units(7, "foo-maintainers", "none", r#"{"repo.code": "write"}"#),
                ]),
            )
            .with_get("https://example.com/api/v1/user", &org_user_json("alice"))
            .with_get(
                "https://example.com/api/v1/teams/1/members?page=1&limit=50",
                &org_member_list_json(&["alice"]),
            )
            .with_get(
                "https://api.opensuse.org/search/owner?project=home%3Aalice&package=foo",
                CONVERT_OWNERS_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/person/alice",
                CONVERT_PERSON_ALICE,
            )
            .with_get("https://api.opensuse.org/person/bob", CONVERT_PERSON_BOB)
            .with_get(
                "https://api.opensuse.org/group/factory-maintainers",
                CONVERT_GROUP_FIXTURE,
            )
            .with_get(
                "https://example.com/api/v1/users/alice",
                &org_user_json("alice"),
            )
            .with_get(
                "https://example.com/api/v1/users/bob",
                &org_user_json("bob"),
            )
            .with_get(
                "https://example.com/api/v1/users/carol",
                &org_user_json("carol"),
            )
            .with_get(
                "https://example.com/api/v1/teams/7/members?page=1&limit=50",
                &org_member_list_json(&["alice", "mallory"]),
            );
        let (obs, gitea) = convert_clients(&http);
        let err = convert_org_precheck(&obs, &gitea, "pool", "home:alice", "foo", "foo", true)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("mallory"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string()
                .contains("not maintainers of home:alice/foo"),
            "unexpected error: {err}"
        );
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn convert_org_precheck_refuses_an_over_broad_reused_team() {
        // HIGH 2, pre-check half: a reused team with access to
        // every repository refuses before the repo is created —
        // and before the maintainers are even resolved.
        let http = convert_org_base_http()
            .with_get("https://example.com/api/v1/orgs/pool", &org_json("pool"))
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[
                    org_team_json(1, "Owners", "owner"),
                    org_team_json_full(
                        7,
                        "foo-maintainers",
                        "none",
                        r#"{"repo.code": "write"}"#,
                        true,
                        false,
                    ),
                ]),
            )
            .with_get("https://example.com/api/v1/user", &org_user_json("alice"))
            .with_get(
                "https://example.com/api/v1/teams/1/members?page=1&limit=50",
                &org_member_list_json(&["alice"]),
            );
        let (obs, gitea) = convert_clients(&http);
        let err = convert_org_precheck(&obs, &gitea, "pool", "home:alice", "foo", "foo", true)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("every repository"),
            "unexpected error: {err}"
        );
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn convert_org_precheck_refuses_a_team_name_over_the_limit() {
        // MEDIUM 1: a repo name so long the derived team name
        // exceeds 255 characters refuses before any server read.
        let http = FakeHttp::new();
        let (obs, gitea) = convert_clients(&http);
        let repo = "r".repeat(250);
        let err = convert_org_precheck(&obs, &gitea, "pool", "home:alice", "foo", &repo, true)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("invalid Gitea team name"),
            "unexpected error: {err}"
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn convert_org_precheck_refuses_a_team_description_over_the_limit() {
        // MEDIUM 3: the derived team description ("Maintainers of
        // pool/<repo>") exceeds 255 characters while the team name
        // itself still fits — refused before any server read.
        let http = FakeHttp::new();
        let (obs, gitea) = convert_clients(&http);
        let repo = "r".repeat(240);
        let err = convert_org_precheck(&obs, &gitea, "pool", "home:alice", "foo", &repo, true)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("over 255 characters"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("shorter --org"),
            "unexpected error: {err}"
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn convert_org_precheck_reports_unmapped_and_invalid_maintainers_together() {
        // MEDIUM 2: carol has no Gitea account and "al ice" is
        // not a valid Gitea login. Neither aborts the loop: one
        // error names both, before any side effect.
        let http = convert_org_base_http()
            .with_get("https://example.com/api/v1/orgs/pool", &org_json("pool"))
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[org_team_json(1, "Owners", "owner")]),
            )
            .with_get("https://example.com/api/v1/user", &org_user_json("alice"))
            .with_get(
                "https://example.com/api/v1/teams/1/members?page=1&limit=50",
                &org_member_list_json(&["alice"]),
            )
            .with_get(
                "https://api.opensuse.org/search/owner?project=home%3Aalice&package=foo",
                CONVERT_OWNERS_INVALID_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/person/alice",
                CONVERT_PERSON_ALICE,
            )
            .with_get("https://api.opensuse.org/person/bob", CONVERT_PERSON_BOB)
            .with_get(
                "https://api.opensuse.org/person/carol",
                CONVERT_PERSON_CAROL,
            )
            .with_get(
                "https://api.opensuse.org/group/factory-maintainers",
                CONVERT_GROUP_INVALID_FIXTURE,
            )
            .with_get(
                "https://example.com/api/v1/users/alice",
                &org_user_json("alice"),
            )
            .with_get(
                "https://example.com/api/v1/users/bob",
                &org_user_json("bob"),
            )
            .with_get_error(
                "https://example.com/api/v1/users/carol",
                ErrorKind::NotFound,
            );
        let (obs, gitea) = convert_clients(&http);
        let err = convert_org_precheck(&obs, &gitea, "pool", "home:alice", "foo", "foo", true)
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("no Gitea account for carol"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("invalid Gitea user names: al ice"),
            "unexpected error: {err}"
        );
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn convert_to_gitea_result_names_the_team_members() {
        let CommandOutput { payload, text, .. } = convert_to_gitea_result(
            "home:alice",
            "foo",
            "pool/foo",
            "main",
            Some("abc123"),
            Some("https://example.com/pool/foo.git#main"),
            Some(1.5),
            Some(("foo-maintainers", &["alice".to_string(), "bob".to_string()])),
            false,
            None,
        );
        assert_eq!(payload["team"], "foo-maintainers");
        assert_eq!(payload["members"][0], "alice");
        assert_eq!(payload["members"][1], "bob");
        assert!(
            text.contains("team foo-maintainers (members alice, bob)"),
            "unexpected result line: {text}"
        );
    }

    #[test]
    fn convert_to_gitea_result_dry_run_names_the_planned_team() {
        let CommandOutput { payload, text, .. } = convert_to_gitea_result(
            "home:alice",
            "foo",
            "pool/foo",
            "main",
            None,
            None,
            None,
            Some(("foo-maintainers", &[])),
            true,
            None,
        );
        assert_eq!(payload["team"], "foo-maintainers");
        assert!(payload["members"].as_array().unwrap().is_empty());
        assert!(
            text.contains("team foo-maintainers"),
            "unexpected result line: {text}"
        );
    }

    #[test]
    fn convert_org_team_setup_reuses_a_team_with_a_none_unit() {
        // A unit granting nothing is less than the created scope,
        // so it passes: the team is reused.
        let http = FakeHttp::new()
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[
                    org_team_json(1, "Owners", "owner"),
                    org_team_json_full(
                        7,
                        "foo-maintainers",
                        "none",
                        r#"{"repo.code": "write", "repo.wiki": "none"}"#,
                        false,
                        false,
                    ),
                ]),
            )
            .with_put("https://example.com/api/v1/teams/7/repos/pool/foo", "")
            .with_get(
                "https://example.com/api/v1/teams/7/repos/pool/foo",
                &org_repo_json("pool", "foo", "https://example.com/pool/foo.git"),
            )
            .with_get(
                "https://example.com/api/v1/teams/7/members?page=1&limit=50",
                &org_member_list_json(&["alice"]),
            )
            .with_put("https://example.com/api/v1/teams/7/members/bob", "")
            .with_get(
                "https://example.com/api/v1/teams/7/members/bob",
                r#"{"login": "bob"}"#,
            );
        let (_, gitea) = convert_clients(&http);
        let setup = ConvertOrgSetup {
            team: "foo-maintainers".to_string(),
            members: vec!["alice".to_string(), "bob".to_string()],
        };
        let (team_id, created, members) =
            convert_org_team_setup(&gitea, "pool", "foo", &setup, true, &DryRun::new(false))
                .unwrap();
        assert_eq!(team_id, 7);
        assert!(!created);
        assert_eq!(members, vec!["alice".to_string(), "bob".to_string()]);
        assert!(http.post_calls().is_empty());
        assert_eq!(http.put_calls().len(), 2);
    }

    #[test]
    fn convert_org_team_setup_refuses_an_unknown_access_level_unquoted() {
        // An unknown level is named without quotes in the refusal.
        let http = FakeHttp::new().with_get(
            "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
            &org_team_list_json(&[
                org_team_json(1, "Owners", "owner"),
                org_team_json_full(
                    7,
                    "foo-maintainers",
                    "none",
                    r#"{"repo.code": "bogus"}"#,
                    false,
                    false,
                ),
            ]),
        );
        let (_, gitea) = convert_clients(&http);
        let setup = ConvertOrgSetup {
            team: "foo-maintainers".to_string(),
            members: vec!["alice".to_string()],
        };
        let err = convert_org_team_setup(&gitea, "pool", "foo", &setup, true, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("unknown access level bogus"),
            "unexpected error: {err}"
        );
        assert!(http.post_calls().is_empty());
        assert!(http.put_calls().is_empty());
    }

    #[test]
    fn convert_to_gitea_dry_run_refuses_a_team_name_over_the_limit() {
        // The dry-run path validates the derived team too: a repo
        // name so long the team name exceeds 255 characters
        // refuses instead of planning a team the live run would
        // refuse.
        let http = FakeHttp::new();
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(true);
        let repo = "r".repeat(250);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            Some(&repo),
            Some("pool"),
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("invalid Gitea team name"),
            "unexpected error: {err}"
        );
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn convert_org_precheck_resolves_a_login_in_two_cases_once() {
        // The same login as a person ("Alice") and a group member
        // ("alice") resolves once: one user read, one member.
        let http = convert_org_base_http()
            .with_get("https://example.com/api/v1/orgs/pool", &org_json("pool"))
            .with_get(
                "https://example.com/api/v1/orgs/pool/teams?page=1&limit=50",
                &org_team_list_json(&[org_team_json(1, "Owners", "owner")]),
            )
            .with_get("https://example.com/api/v1/user", &org_user_json("alice"))
            .with_get(
                "https://example.com/api/v1/teams/1/members?page=1&limit=50",
                &org_member_list_json(&["alice"]),
            )
            .with_get(
                "https://api.opensuse.org/search/owner?project=home%3Aalice&package=foo",
                CONVERT_OWNERS_CASE_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/person/Alice",
                CONVERT_PERSON_ALICE_UPPER,
            )
            .with_get(
                "https://api.opensuse.org/group/factory-maintainers",
                CONVERT_GROUP_CASE_FIXTURE,
            )
            .with_get(
                "https://example.com/api/v1/users/Alice",
                &org_user_json("alice"),
            );
        let (obs, gitea) = convert_clients(&http);
        let setup =
            convert_org_precheck(&obs, &gitea, "pool", "home:alice", "foo", "foo", true).unwrap();
        assert_eq!(setup.members, vec!["alice".to_string()]);
        assert_eq!(
            http.get_calls()
                .iter()
                .filter(|(url, _)| url == "https://example.com/api/v1/users/Alice")
                .count(),
            1
        );
    }

    #[test]
    fn convert_to_gitea_post_create_failure_names_the_orphaned_repo_and_team() {
        // The clone URL is refused before git runs, so the push
        // itself never executes — but the failure lands in the
        // same post-create wrapper a failed push lands in: the
        // repo (and the team, created by this run) stay behind,
        // and the error names both with the recovery.
        let http = convert_org_http()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"home:alice/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"9444ad22a238286bca9bf649b2aef01d\" size=\"10\" mtime=\"1700000000\"/></directory>",
            )
            .with_get_to_file(
                "https://api.opensuse.org/source/home:alice/foo/foo.spec?expand=1&rev=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                b"Name: foo\n",
            )
            .with_post(
                "https://example.com/api/v1/orgs/pool/repos",
                &org_repo_json("pool", "foo", "https://example.com/pool/foo.git?x=1"),
            )
            .with_post(
                "https://example.com/api/v1/orgs/pool/teams",
                &org_created_team_json(7, "foo-maintainers"),
            )
            .with_put("https://example.com/api/v1/teams/7/repos/pool/foo", "")
            .with_get(
                "https://example.com/api/v1/teams/7/repos/pool/foo",
                &org_repo_json("pool", "foo", "https://example.com/pool/foo.git"),
            )
            .with_get(
                "https://example.com/api/v1/teams/7/members?page=1&limit=50",
                "[]",
            )
            .with_put("https://example.com/api/v1/teams/7/members/alice", "")
            .with_get(
                "https://example.com/api/v1/teams/7/members/alice",
                r#"{"login": "alice"}"#,
            )
            .with_put("https://example.com/api/v1/teams/7/members/bob", "")
            .with_get(
                "https://example.com/api/v1/teams/7/members/bob",
                r#"{"login": "bob"}"#,
            )
            .with_put("https://example.com/api/v1/teams/7/members/carol", "")
            .with_get(
                "https://example.com/api/v1/teams/7/members/carol",
                r#"{"login": "carol"}"#,
            );
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            Some("pool"),
            None,
            None,
            None,
            false,
            true,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("pool/foo"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("foo-maintainers"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string()
                .contains("delete the repository and the team foo-maintainers"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn convert_poll_sync_times_out_naming_the_last_read_error() {
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            ErrorKind::NotFound,
        );
        let (obs, _) = convert_clients(&http);
        let err = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|_| false,
            Duration::from_millis(50),
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
        assert!(
            err.to_string().contains("did not sync it within"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("the last sync read failed"),
            "unexpected error: {err}"
        );
        assert_eq!(
            err.remediation_opt(),
            Some(
                "the package is already wired to the repository; re-trigger the sync with `geectl --live service trigger home:alice foo`"
            ),
            "the timeout must name the re-trigger as its fix; remediation: {:?}",
            err.remediation_opt()
        );
    }

    #[test]
    fn convert_poll_sync_headerless_429_stops_without_another_read() {
        // A 429 without a usable Retry-After is never retried:
        // the poll returns the throttling error after one read
        // instead of re-reading on the poll cadence.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            ErrorKind::RateLimited,
        );
        let (obs, _) = convert_clients(&http);
        let err = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|_| false,
            Duration::from_millis(500),
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::RateLimited);
        assert_eq!(http.whole_file_get_calls().len(), 1);
    }

    #[test]
    fn convert_poll_sync_past_cap_429_stops_without_another_read() {
        // A 429 naming a wait past the cap returns at once:
        // polling again sooner than asked hammers the
        // throttle, and waiting it out stalls the convert.
        let http = FakeHttp::new().with_get_error_retry_after_signal(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            ErrorKind::RateLimited,
            crate::error::RetryAfterSignal::Wait(Duration::from_secs(120)),
        );
        let (obs, _) = convert_clients(&http);
        let err = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|_| false,
            Duration::from_millis(500),
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::RateLimited);
        assert_eq!(err.retry_after(), Some(Duration::from_secs(120)));
        assert_eq!(http.whole_file_get_calls().len(), 1);
    }

    #[test]
    fn convert_poll_sync_named_wait_that_cannot_fit_times_out_without_another_read() {
        // A named wait within the cap but longer than the
        // time left: the poll sleeps out the remainder and
        // times out — a clipped sleep followed by a read
        // would re-ask sooner than the server asked.
        let http = FakeHttp::new().with_get_error_retry_after_signal(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            ErrorKind::RateLimited,
            crate::error::RetryAfterSignal::Wait(Duration::from_secs(2)),
        );
        let (obs, _) = convert_clients(&http);
        let err = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|_| false,
            Duration::from_millis(50),
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
        assert_eq!(http.whole_file_get_calls().len(), 1);
    }

    #[test]
    fn convert_poll_sync_named_wait_inside_the_poll_floor_still_reads_at_the_deadline() {
        // A named wait shorter than the poll interval does
        // not trigger the no-read timeout: the poll floor
        // governs, and the final deadline read still runs.
        // Driven on a controlled clock: with exact sleeps the
        // reads land at 0/200/400/500ms (four GETs); when
        // sleeps overshoot by 30ms the third read lands at
        // 460ms, the remaining 40ms cannot fit the 50ms named
        // wait, and the correct stop is three GETs. Real
        // sleeps raced those schedules against each other.
        for (overshoot, expected_gets) in [(Duration::ZERO, 4), (Duration::from_millis(30), 3)] {
            let http = FakeHttp::new().with_get_error_retry_after_signal(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                ErrorKind::RateLimited,
                crate::error::RetryAfterSignal::Wait(Duration::from_millis(50)),
            );
            let (obs, _) = convert_clients(&http);
            let clock = std::cell::Cell::new(Instant::now());
            let err = convert_poll_sync_with_clock(
                &obs,
                "home:alice",
                "foo",
                "abcdef1234567890abcdef1234567890abcdef12",
                "https://example.com/foo#main",
                &|_| false,
                Duration::from_millis(500),
                Duration::from_millis(200),
                &|| clock.get(),
                &|duration| clock.set(clock.get() + duration + overshoot),
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Timeout);
            assert_eq!(
                http.whole_file_get_calls().len(),
                expected_gets,
                "overshoot {overshoot:?}"
            );
        }
    }

    #[test]
    fn convert_poll_sync_throttled_wire_read_stops_without_another_read() {
        // The primary read succeeds with an unrelated
        // commit; the secondary wire re-read is throttled
        // headerless. That error is not discarded: the poll
        // returns it instead of re-reading on cadence.
        let head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let http = FakeHttp::new().with_get_result_sequence(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            &[
                Ok("mtime: 1763900000\ncommit: cccccccccccccccccccccccccccccccccccccccc\nurl: https://example.com/pool/foo.git\nrevision: main\n"),
                Err(ErrorKind::RateLimited),
            ],
        );
        let (obs, _) = convert_clients(&http);
        let err = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            head,
            "https://example.com/pool/foo.git#main",
            &|commit| commit == head,
            Duration::from_millis(500),
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::RateLimited);
        assert_eq!(http.whole_file_get_calls().len(), 2);
    }

    #[test]
    fn convert_poll_sync_secondary_named_wait_timeout_names_the_throttle() {
        // The primary read succeeds unrelated; the secondary
        // wire re-read names a wait that cannot fit before the
        // deadline. The timeout names that throttling error,
        // not a generic did-not-sync.
        let head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let http = FakeHttp::new().with_get_signal_result_sequence(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            &[
                Ok("mtime: 1763900000\ncommit: cccccccccccccccccccccccccccccccccccccccc\nurl: https://example.com/pool/foo.git\nrevision: main\n"),
                Err((
                    ErrorKind::RateLimited,
                    crate::error::RetryAfterSignal::Wait(Duration::from_secs(30)),
                )),
            ],
        );
        let (obs, _) = convert_clients(&http);
        let err = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            head,
            "https://example.com/pool/foo.git#main",
            &|commit| commit == head,
            Duration::from_millis(500),
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("canned GET error"),
            "timeout names the secondary throttle: {err}"
        );
        assert_eq!(http.whole_file_get_calls().len(), 2);
    }

    #[test]
    fn convert_poll_sync_returns_when_the_head_lands() {
        let head = "abcdef1234567890abcdef1234567890abcdef12";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            &format!("mtime: 1763900000\ncommit: {head}\nurl: https://example.com/pool/foo.git\nrevision: main\n"),
        );
        let (obs, _) = convert_clients(&http);
        let (lag, synced) = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            head,
            "https://example.com/pool/foo.git#main",
            &|commit| commit == head,
            Duration::from_millis(50),
            Duration::from_millis(10),
        )
        .unwrap();
        assert!(lag < 1.0, "unexpected lag: {lag}");
        assert_eq!(synced, head, "the poll must return the synced head");
    }

    #[test]
    fn convert_poll_sync_accepts_a_descendant_head() {
        let head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let newer = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            &format!("mtime: 1763900000\ncommit: {newer}\nurl: https://example.com/pool/foo.git\nrevision: main\n"),
        );
        let (obs, _) = convert_clients(&http);
        let (lag, synced) = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            head,
            "https://example.com/pool/foo.git#main",
            &|commit| commit == head || commit == newer,
            Duration::from_millis(50),
            Duration::from_millis(10),
        )
        .unwrap();
        assert!(lag < 1.0, "unexpected lag: {lag}");
        assert_eq!(
            synced, newer,
            "the poll must return the newer synced head, not the pushed head"
        );
    }

    #[test]
    fn convert_poll_sync_keeps_polling_an_unrelated_head() {
        let head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let other = "cccccccccccccccccccccccccccccccccccccccc";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            &format!("mtime: 1763900000\ncommit: {other}\nurl: https://example.com/pool/foo.git\nrevision: main\n"),
        );
        let (obs, _) = convert_clients(&http);
        let err = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            head,
            "https://example.com/pool/foo.git#main",
            &|commit| commit == head,
            Duration::from_millis(50),
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
    }

    #[test]
    fn convert_poll_sync_keeps_polling_a_symbolic_synced_commit() {
        // The obsinfo commit is server data: a branch name must
        // never be accepted, even by a permissive currency check —
        // the SHA gate, not the check, rejects it.
        let head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            "mtime: 1763900000\ncommit: main\nurl: https://example.com/pool/foo.git\nrevision: main\n",
        );
        let (obs, _) = convert_clients(&http);
        let err = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            head,
            "https://example.com/pool/foo.git#main",
            &|_| true,
            Duration::from_millis(50),
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
    }

    #[test]
    fn convert_poll_sync_keeps_polling_an_option_shaped_synced_commit() {
        // An option-shaped server value must never reach the
        // ancestry check as an argument: it is "not yet", never
        // an acceptance, even for a permissive currency check.
        let head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            "mtime: 1763900000\ncommit: --is-ancestor\nurl: https://example.com/pool/foo.git\nrevision: main\n",
        );
        let (obs, _) = convert_clients(&http);
        let err = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            head,
            "https://example.com/pool/foo.git#main",
            &|_| true,
            Duration::from_millis(50),
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
    }

    #[test]
    fn convert_poll_sync_fails_fast_when_the_wire_changes() {
        // A concurrent convert overwrote this convert's wire: the
        // OBS side syncs the winner's head, so the poll must fail
        // as became-git-backed on the first re-read, not burn the
        // full timeout and fail as a timeout.
        let head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let other = "cccccccccccccccccccccccccccccccccccccccc";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            &format!("mtime: 1763900000\ncommit: {other}\nurl: https://example.com/other\nrevision: main\n"),
        );
        let (obs, _) = convert_clients(&http);
        let err = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            head,
            "https://example.com/foo#main",
            &|commit| commit == head,
            Duration::from_millis(50),
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("became git-backed while converting"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("https://example.com/other#main"),
            "the refusal must name the wired repo; error: {err}"
        );
    }

    #[test]
    fn convert_poll_sync_fails_fast_without_echoing_a_credentialed_winner() {
        // The poll fail-fast arm of the became-git-backed refusal
        // names the winner's wire verbatim too (plusky CR on
        // #1255): the same stored-URL echo as the already-git-backed
        // refusal, from the obsinfo re-read.
        let head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let other = "cccccccccccccccccccccccccccccccccccccccc";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            &format!("mtime: 1763900000\ncommit: {other}\nurl: https://user:MARKER@example.org/other\nrevision: main\n"),
        );
        let (obs, _) = convert_clients(&http);
        let err = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            head,
            "https://example.com/foo#main",
            &|commit| commit == head,
            Duration::from_millis(50),
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let text = err.to_string();
        assert!(
            text.contains("became git-backed while converting"),
            "unexpected error: {text}"
        );
        assert!(
            !text.contains("MARKER"),
            "the refusal must not echo the credential; error: {text}"
        );
        assert!(
            text.contains("https://example.org/other#main"),
            "the refusal must still name the sanitized wired repo; error: {text}"
        );
    }

    #[test]
    fn convert_poll_sync_timeout_names_the_last_seen_commit() {
        // The OBS side synced a commit that is not the pushed
        // head, and the wire still names this convert's repo: the
        // timeout must say which commit it synced, not only that
        // the push did not land — and its remediation must name
        // re-pushing the head, not deleting the repo: the package
        // is wired to this repository, so the synced commit is
        // unexpected here, not another repo's head.
        let head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let other = "cccccccccccccccccccccccccccccccccccccccc";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            &format!("mtime: 1763900000\ncommit: {other}\nurl: https://example.com/pool/foo.git\nrevision: main\n"),
        );
        let (obs, _) = convert_clients(&http);
        let err = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            head,
            "https://example.com/pool/foo.git#main",
            &|commit| commit == head,
            Duration::from_millis(50),
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
        assert!(
            err.to_string()
                .contains(&format!("last synced commit {other}, not the pushed head")),
            "unexpected error: {err}"
        );
        assert_eq!(
            err.remediation_opt(),
            Some(
                "the OBS side synced commit cccccccccccccccccccccccccccccccccccccccc, not the pushed head aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa: the package synced an unexpected commit on this repository; re-push the head and re-trigger the sync with `geectl --live service trigger home:alice foo`"
            ),
            "the timeout must name the re-push, not the orphan repo; remediation: {:?}",
            err.remediation_opt()
        );
    }

    #[test]
    fn convert_poll_sync_timeout_rereads_the_wire_before_naming_the_orphan_repo() {
        // The wire changed to another repo after the last
        // successful re-read, and every poll read after that
        // failed, so the fail-fast never fired: the timeout must
        // re-read the wire once more and name the orphan repo
        // only because that re-read names another repo. A zero
        // timeout makes the deadline land after exactly one poll
        // iteration, so the three GETs answer from the sequence
        // in order: the poll read, the fail-fast re-read, then
        // the timeout re-read.
        let head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let other = "cccccccccccccccccccccccccccccccccccccccc";
        let this_repo = format!(
            "mtime: 1763900000\ncommit: {other}\nurl: https://example.com/pool/foo.git\nrevision: main\n"
        );
        let other_repo = format!(
            "mtime: 1763900000\ncommit: {other}\nurl: https://example.com/other\nrevision: main\n"
        );
        let http = FakeHttp::new().with_get_sequence(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            &[&this_repo, &this_repo, &other_repo],
        );
        let (obs, _) = convert_clients(&http);
        let err = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            head,
            "https://example.com/pool/foo.git#main",
            &|commit| commit == head,
            Duration::ZERO,
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
        assert_eq!(
            err.remediation_opt(),
            Some(
                "the OBS side synced commit cccccccccccccccccccccccccccccccccccccccc, not the pushed head aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa: the package is wired to another repository; delete the created repository instead of re-triggering the sync"
            ),
            "the timeout must name the orphan repo when the timeout re-read names another repo; remediation: {:?}",
            err.remediation_opt()
        );
    }

    #[test]
    fn convert_poll_sync_timeout_names_the_repush_when_the_wire_cannot_be_reread() {
        // The obsinfo body carries a commit but no url or
        // revision, so every re-read fails as unusable while the
        // poll reads succeed: the wire cannot be proven foreign
        // at timeout time, so the timeout must name re-pushing
        // the head, not deleting the repo.
        let head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let other = "cccccccccccccccccccccccccccccccccccccccc";
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            &format!("mtime: 1763900000\ncommit: {other}\n"),
        );
        let (obs, _) = convert_clients(&http);
        let err = convert_poll_sync(
            &obs,
            "home:alice",
            "foo",
            head,
            "https://example.com/pool/foo.git#main",
            &|commit| commit == head,
            Duration::from_millis(50),
            Duration::from_millis(10),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
        assert!(
            err.to_string()
                .contains(&format!("last synced commit {other}, not the pushed head")),
            "unexpected error: {err}"
        );
        assert_eq!(
            err.remediation_opt(),
            Some(
                "the OBS side synced commit cccccccccccccccccccccccccccccccccccccccc, not the pushed head aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa: the package synced an unexpected commit on this repository; re-push the head and re-trigger the sync with `geectl --live service trigger home:alice foo`"
            ),
            "the timeout must name the re-push when the wire cannot be re-read; remediation: {:?}",
            err.remediation_opt()
        );
    }

    #[test]
    fn convert_push_wire_recovery_names_the_trigger_on_a_sync_timeout() {
        let err = GeectlError::new(ErrorKind::Timeout, "the push landed")
            .with_remediation(
                "the package is already wired to the repository; re-trigger the sync with `geectl --live service trigger home:alice foo`",
            );
        let (team_note, recovery) = convert_push_wire_recovery(&err, &None);
        assert!(team_note.is_empty(), "no team, no note: {team_note}");
        assert!(
            recovery.contains("geectl --live service trigger home:alice foo"),
            "the recovery must name the re-trigger; recovery: {recovery}"
        );
        assert!(
            !recovery.contains("delete the repository"),
            "the recovery must not name the non-converging delete; recovery: {recovery}"
        );
    }

    #[test]
    fn convert_push_wire_recovery_keeps_delete_and_rerun_without_a_remediation() {
        let err = GeectlError::new(ErrorKind::Timeout, "the push landed");
        let (team_note, recovery) = convert_push_wire_recovery(&err, &None);
        assert!(team_note.is_empty(), "no team, no note: {team_note}");
        assert_eq!(
            recovery, "delete the repository, or re-run with --repo",
            "without its own remediation the timeout keeps the generic recovery"
        );
    }

    #[test]
    fn convert_push_wire_recovery_keeps_the_team_note_on_a_timeout() {
        let err = GeectlError::new(ErrorKind::Timeout, "the push landed")
            .with_remediation(
                "the package is already wired to the repository; re-trigger the sync with `geectl --live service trigger home:alice foo`",
            );
        let org_team = Some((
            "foo-maintainers".to_string(),
            vec!["alice".to_string()],
            true,
        ));
        let (team_note, recovery) = convert_push_wire_recovery(&err, &org_team);
        assert!(
            team_note.contains("foo-maintainers"),
            "the team note must survive the timeout override; note: {team_note}"
        );
        assert!(
            recovery.contains("geectl --live service trigger home:alice foo"),
            "the recovery must still name the re-trigger; recovery: {recovery}"
        );
    }

    #[test]
    fn convert_push_wire_recovery_names_the_wired_repo_on_a_became_git_backed_failure() {
        // The loser of a concurrent convert: the package is wired
        // to the winner's repo, so the recovery names the wired
        // repo and the orphan repo to delete — never the re-run,
        // which refuses as already git-backed.
        let err = GeectlError::new(
            ErrorKind::InvalidInput,
            "package home:alice/foo became git-backed while converting (scmsync: https://example.com/other#main); nothing to convert",
        );
        let (team_note, recovery) = convert_push_wire_recovery(&err, &None);
        assert!(team_note.is_empty(), "no team, no note: {team_note}");
        assert!(
            recovery.contains("delete your orphan repository"),
            "the recovery must name the orphan repo; recovery: {recovery}"
        );
        assert!(
            recovery.contains("the package is wired to https://example.com/other#main"),
            "the recovery must name the wired repo; recovery: {recovery}"
        );
        assert!(
            !recovery.contains("re-run"),
            "the recovery must not suggest the re-run; recovery: {recovery}"
        );
    }

    #[test]
    fn convert_push_wire_recovery_names_the_wired_repo_and_team_on_a_became_git_backed_failure() {
        let err = GeectlError::new(
            ErrorKind::InvalidInput,
            "package home:alice/foo became git-backed while converting (scmsync: https://example.com/other#main); nothing to convert",
        );
        let org_team = Some((
            "foo-maintainers".to_string(),
            vec!["alice".to_string()],
            true,
        ));
        let (team_note, recovery) = convert_push_wire_recovery(&err, &org_team);
        assert!(
            team_note.contains("foo-maintainers"),
            "the team note must survive; note: {team_note}"
        );
        assert!(
            recovery.contains("delete the repository and the team foo-maintainers"),
            "the recovery must name the team to delete; recovery: {recovery}"
        );
        assert!(
            recovery.contains("the package is wired to https://example.com/other#main"),
            "the recovery must name the wired repo; recovery: {recovery}"
        );
        assert!(
            !recovery.contains("re-run"),
            "the recovery must not suggest the re-run; recovery: {recovery}"
        );
    }

    #[test]
    fn convert_push_wire_recovery_keeps_the_team_note_on_a_became_git_backed_failure() {
        let err = GeectlError::new(
            ErrorKind::InvalidInput,
            "package home:alice/foo became git-backed while converting (scmsync: https://example.com/other#main); nothing to convert",
        );
        let org_team = Some((
            "foo-maintainers".to_string(),
            vec!["alice".to_string()],
            false,
        ));
        let (team_note, recovery) = convert_push_wire_recovery(&err, &org_team);
        assert!(
            team_note.contains("already existed before this run"),
            "the team note must say the team pre-existed; note: {team_note}"
        );
        assert!(
            recovery.contains(
                "delete the repository; the package is wired to https://example.com/other#main"
            ),
            "the recovery must name the wired repo; recovery: {recovery}"
        );
        assert!(
            !recovery.contains("re-run"),
            "the recovery must not suggest the re-run; recovery: {recovery}"
        );
    }

    #[test]
    fn convert_push_wire_recovery_keeps_delete_and_rerun_for_other_invalid_input() {
        // Only a became-git-backed failure rewrites the recovery:
        // any other refusal after the repo creation keeps the
        // delete/re-run text.
        let err = GeectlError::new(
            ErrorKind::InvalidInput,
            "package home:alice/foo is linked; its source lives in another package and cannot be converted",
        );
        let (team_note, recovery) = convert_push_wire_recovery(&err, &None);
        assert!(team_note.is_empty(), "no team, no note: {team_note}");
        assert_eq!(
            recovery, "delete the repository, or re-run with --repo",
            "a non-became refusal keeps the generic recovery"
        );
    }

    #[test]
    fn convert_push_wire_wrap_error_propagates_the_timeout_remediation() {
        // The wrapped timeout error must carry the re-trigger as
        // its remediation field, not only inside the long context
        // string: a remediation-field-only consumer otherwise
        // sees the kind's generic "retry" line, which does not
        // converge for a timed-out convert.
        let err = GeectlError::new(ErrorKind::Timeout, "the push landed")
            .with_remediation(
                "the package is already wired to the repository; re-trigger the sync with `geectl --live service trigger home:alice foo`",
            );
        let wrapped = convert_push_wire_wrap_error(err, &None, "alice/foo");
        assert_eq!(wrapped.kind(), ErrorKind::Timeout);
        assert!(
            wrapped
                .to_string()
                .contains("conversion failed after creating Gitea repository alice/foo"),
            "unexpected error: {wrapped}"
        );
        assert!(
            wrapped
                .to_string()
                .contains("geectl --live service trigger home:alice foo"),
            "the wrapped context must still name the re-trigger; error: {wrapped}"
        );
        assert_eq!(
            wrapped.remediation_opt(),
            Some(
                "the package is already wired to the repository; re-trigger the sync with `geectl --live service trigger home:alice foo`"
            ),
            "the wrapped error must carry the trigger as its remediation; remediation: {:?}",
            wrapped.remediation_opt()
        );
    }

    #[test]
    fn convert_push_wire_wrap_error_keeps_no_remediation_without_one() {
        let err = GeectlError::new(ErrorKind::Timeout, "the push landed");
        let wrapped = convert_push_wire_wrap_error(err, &None, "alice/foo");
        assert_eq!(wrapped.kind(), ErrorKind::Timeout);
        assert_eq!(
            wrapped.remediation_opt(),
            None,
            "without an inner remediation the wrapped error carries none"
        );
        assert!(
            wrapped
                .to_string()
                .contains("delete the repository, or re-run with --repo"),
            "unexpected error: {wrapped}"
        );
    }

    #[test]
    fn convert_to_gitea_dry_run_validates_names() {
        let http = FakeHttp::new();
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(true);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "not a project!",
            "foo",
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            Some("bad repo!"),
            None,
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            Some("bad org!"),
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn convert_to_gitea_refuses_an_already_git_backed_package() {
        let obsinfo = "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://example.com/foo\nrevision: main\ntrackingbranch: main\n";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\"><title>Foo</title></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                obsinfo,
            );
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("already git-backed"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("https://example.com/foo#main"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn convert_to_gitea_refuses_an_already_git_backed_package_without_echoing_a_credentialed_meta_scmsync()
     {
        // Plusky CR on #1255: the already-git-backed refusal
        // interpolates the stored scmsync URL verbatim, so a
        // pre-existing credentialed meta value echoes even though
        // new writes refuse it. The refusal names the sanitized
        // repo, never the credential.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_meta",
            "<package name=\"foo\" project=\"home:alice\"><title>Foo</title><scmsync>https://user:MARKER@example.org/repo</scmsync></package>",
        );
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let text = err.to_string();
        assert!(
            text.contains("already git-backed"),
            "unexpected error: {text}"
        );
        assert!(
            !text.contains("MARKER"),
            "the refusal must not echo the credential; error: {text}"
        );
        assert!(
            text.contains("https://example.org/repo"),
            "the refusal must still name the sanitized repo; error: {text}"
        );
    }

    #[test]
    fn convert_to_gitea_refuses_an_already_git_backed_package_without_echoing_a_credentialed_obsinfo_scmsync()
     {
        // The obsinfo source of the same refusal: the
        // `_scmsync.obsinfo` `url` + `revision` reach the refusal
        // verbatim too.
        let obsinfo = "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://user:MARKER@example.org/repo\nrevision: main\ntrackingbranch: main\n";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\"><title>Foo</title></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                obsinfo,
            );
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let text = err.to_string();
        assert!(
            text.contains("already git-backed"),
            "unexpected error: {text}"
        );
        assert!(
            !text.contains("MARKER"),
            "the refusal must not echo the credential; error: {text}"
        );
        assert!(
            text.contains("https://example.org/repo#main"),
            "the refusal must still name the sanitized repo; error: {text}"
        );
    }

    #[test]
    fn convert_to_gitea_refuses_an_existing_gitea_repo() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\"><title>Foo</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get("https://example.com/api/v1/user", "{\"login\": \"alice\"}")
            .with_get(
                "https://example.com/api/v1/repos/alice/foo",
                "{\"owner\": {\"login\": \"alice\"}, \"name\": \"foo\", \"full_name\": \"alice/foo\", \"default_branch\": \"main\", \"private\": false, \"clone_url\": \"https://example.com/alice/foo.git\", \"ssh_url\": \"git@example.com:alice/foo.git\"}",
            );
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("already exists"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn convert_to_gitea_refuses_a_missing_gitea_token() {
        // No unauthenticated Gitea client exists: the
        // construction itself refuses with MissingCredentials
        // before any backend is contacted.
        let http = FakeHttp::new();
        let err =
            GiteaClient::with_base(&http, "https://example.com", crate::auth::Credentials::None)
                .err()
                .expect("a credential-less client must refuse");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn convert_to_gitea_refuses_a_linked_package() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\"><title>Foo</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get("https://example.com/api/v1/user", "{\"login\": \"alice\"}")
            .with_get_error(
                "https://example.com/api/v1/repos/alice/foo",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"home:alice/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"5\" mtime=\"1700000000\"/><linkinfo project=\"home:alice\" package=\"foo\"/></directory>",
            );
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("is linked"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn convert_to_gitea_refuses_an_empty_package() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\"><title>Foo</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get("https://example.com/api/v1/user", "{\"login\": \"alice\"}")
            .with_get_error(
                "https://example.com/api/v1/repos/alice/foo",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"home:alice/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"></directory>",
            );
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("has no source files"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn convert_to_gitea_refuses_a_backslash_filename() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\"><title>Foo</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get("https://example.com/api/v1/user", "{\"login\": \"alice\"}")
            .with_get_error(
                "https://example.com/api/v1/repos/alice/foo",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"home:alice/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"evil\\file.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"5\" mtime=\"1700000000\"/></directory>",
            );
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("invalid file name"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn convert_to_gitea_refuses_case_colliding_filenames() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\"><title>Foo</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get("https://example.com/api/v1/user", "{\"login\": \"alice\"}")
            .with_get_error(
                "https://example.com/api/v1/repos/alice/foo",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"home:alice/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"Foo.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"5\" mtime=\"1700000000\"/><entry name=\"foo.spec\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"5\" mtime=\"1700000000\"/></directory>",
            );
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("collide case-insensitively"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn convert_to_gitea_refuses_a_listing_without_srcmd5() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\"><title>Foo</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get("https://example.com/api/v1/user", "{\"login\": \"alice\"}")
            .with_get_error(
                "https://example.com/api/v1/repos/alice/foo",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo",
                "<directory name=\"home:alice/foo\" rev=\"1\" vrev=\"1\"><entry name=\"foo.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"5\" mtime=\"1700000000\"/></directory>",
            );
        let (obs, gitea) = convert_clients(&http);
        let dry_run = DryRun::new(false);
        let err = convert_to_gitea(
            &obs,
            &gitea,
            "home:alice",
            "foo",
            None,
            None,
            None,
            None,
            None,
            false,
            false,
            &dry_run,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("carries no srcmd5"),
            "unexpected error: {err}"
        );
    }

    fn convert_obsinfo_body(commit: &str, tracking: Option<&str>) -> String {
        let tracking = tracking
            .map(|branch| format!("trackingbranch: {branch}\n"))
            .unwrap_or_default();
        format!(
            "mtime: 1\ncommit: {commit}\nurl: https://example.com/foo\nrevision: main\n{tracking}"
        )
    }

    fn convert_meta_body(scmsync: &str) -> String {
        format!(
            "<package name=\"foo\" project=\"home:alice\"><title>Foo</title><scmsync>{scmsync}</scmsync></package>"
        )
    }

    #[test]
    fn confirm_convert_sync_accepts_the_tracked_branch() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://example.com/foo#main"),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                &convert_obsinfo_body("abcdef1234567890abcdef1234567890abcdef12", Some("main")),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap();
    }

    #[test]
    fn confirm_convert_sync_refuses_a_branch_mismatch() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://example.com/foo#main"),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                &convert_obsinfo_body("abcdef1234567890abcdef1234567890abcdef12", Some("other")),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("tracks branch other instead of main"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn confirm_convert_sync_refuses_a_missing_scmsync_record() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://example.com/foo#main"),
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("no longer reports a scmsync URL"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn confirm_convert_sync_accepts_a_branch_tracking_obsinfo_without_a_trackingbranch_line() {
        // The plain `url#branch` shape: the backend writes
        // `revision: main` and no `trackingbranch:` line, so the
        // revision names the tracked branch.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://example.com/foo#main"),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                &convert_obsinfo_body("abcdef1234567890abcdef1234567890abcdef12", None),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap();
    }

    #[test]
    fn confirm_convert_sync_refuses_a_revision_branch_mismatch() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://example.com/foo#other"),
            ).with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            "mtime: 1\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://example.com/foo\nrevision: other\n",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#other",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("tracks branch other instead of main"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn confirm_convert_sync_accepts_a_pinned_revision_without_a_trackingbranch_line() {
        // A pinned revision with no trackingbranch names no branch,
        // so the branch check is skipped and the commit check — the
        // synced commit is the pushed head — is the proof.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://example.com/foo#abcdef1234567890abcdef1234567890abcdef12"),
            ).with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            "mtime: 1\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://example.com/foo\nrevision: abcdef1234567890abcdef1234567890abcdef12\n",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#abcdef1234567890abcdef1234567890abcdef12",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap();
    }

    #[test]
    fn confirm_convert_sync_refuses_a_commit_mismatch() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://example.com/foo#main"),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                &convert_obsinfo_body("1111111111111111111111111111111111111111", Some("main")),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("neither the pushed head"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn confirm_convert_sync_accepts_a_descendant_synced_commit() {
        // A newer commit can land between the poll breaking and
        // this re-read: the confirm applies the poll's currency
        // check, so a descendant of the pushed head passes.
        let head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let newer = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://example.com/foo#main"),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                &convert_obsinfo_body(newer, Some("main")),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            newer,
            head,
            "https://example.com/foo#main",
            &|commit| commit == head || commit == newer,
        )
        .unwrap();
    }

    #[test]
    fn confirm_convert_sync_refuses_a_non_sha_synced_commit() {
        // The re-read commit is server data: a branch name must
        // never be accepted, even by a permissive currency check —
        // the SHA gate, not the check, rejects it.
        let head = "abcdef1234567890abcdef1234567890abcdef12";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://example.com/foo#main"),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                &convert_obsinfo_body("main", Some("main")),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            head,
            head,
            "https://example.com/foo#main",
            &|_| true,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string().contains("malformed synced commit"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn confirm_convert_sync_refuses_a_different_wired_repo() {
        // Two converts of one package pass the pre-wire re-check
        // together and a wire landing in the guard transit
        // overwrites the first: the convert whose repo is not
        // the wired one must fail here, naming the wired repo,
        // instead of reporting success.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://example.com/foo#main"),
            ).with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            "mtime: 1\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://example.com/other\nrevision: main\n",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("became git-backed while converting"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("https://example.com/other#main"),
            "the refusal must name the wired repo; error: {err}"
        );
    }

    #[test]
    fn translate_convert_wire_error_names_the_winner_on_a_meta_conflict() {
        // The guard conflicted on the scmsync field and the
        // re-read names the winner's repo: the loser fails as
        // became-git-backed naming the winner, not as a bare
        // package-meta conflict.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_meta",
            &convert_meta_body("https://example.com/winner#main"),
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = translate_convert_wire_error(
            &obs,
            "home:alice",
            "foo",
            "https://example.com/loser#main",
            GeectlError::new(ErrorKind::PackageMetaChanged, "conflicting fields: scmsync"),
        );
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("became git-backed while converting"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("https://example.com/winner#main"),
            "the refusal must name the winner; error: {err}"
        );
    }

    #[test]
    fn translate_convert_wire_error_propagates_without_a_winner() {
        // A meta conflict whose re-read names no other repo —
        // and any non-conflict failure — propagates unchanged.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_meta",
            "<package name=\"foo\" project=\"home:alice\"><title>Foo</title></package>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = translate_convert_wire_error(
            &obs,
            "home:alice",
            "foo",
            "https://example.com/loser#main",
            GeectlError::new(ErrorKind::PackageMetaChanged, "conflicting fields: title"),
        );
        assert_eq!(err.kind(), ErrorKind::PackageMetaChanged);
        let err = translate_convert_wire_error(
            &obs,
            "home:alice",
            "foo",
            "https://example.com/loser#main",
            GeectlError::new(ErrorKind::ServerError, "boom"),
        );
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn confirm_convert_sync_refuses_a_credentialed_obsinfo_winner_without_echoing_it() {
        // The obsinfo arm of the confirm-time became-git-backed
        // refusal: the winner's wire landed before the obsinfo
        // read, so its credentialed URL names the refusal.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            "mtime: 1763900000\ncommit: cccccccccccccccccccccccccccccccccccccccc\nurl: https://user:MARKER@example.org/other\nrevision: main\n",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "https://example.com/foo#main",
            &|commit| commit == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let text = err.to_string();
        assert!(
            text.contains("became git-backed while converting"),
            "unexpected error: {text}"
        );
        assert!(
            !text.contains("MARKER"),
            "the refusal must not echo the credential; error: {text}"
        );
        assert!(
            text.contains("https://example.org/other#main"),
            "the refusal must still name the sanitized wired repo; error: {text}"
        );
    }

    #[test]
    fn confirm_convert_sync_refuses_a_credentialed_meta_winner_without_echoing_it() {
        // The meta arm of the same refusal: the obsinfo read still
        // names this convert's repo, but the winner's wire landed
        // between the obsinfo read and the meta read, so the meta
        // scmsync names it.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://user:MARKER@example.org/other#main"),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                &convert_obsinfo_body("abcdef1234567890abcdef1234567890abcdef12", Some("main")),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let text = err.to_string();
        assert!(
            text.contains("became git-backed while converting"),
            "unexpected error: {text}"
        );
        assert!(
            !text.contains("MARKER"),
            "the refusal must not echo the credential; error: {text}"
        );
        assert!(
            text.contains("https://example.org/other#main"),
            "the refusal must still name the sanitized wired repo; error: {text}"
        );
    }

    #[test]
    fn confirm_convert_sync_refuses_a_different_wired_branch() {
        // The URL check runs before the branch check: a re-read
        // URL naming another branch is a different wire, not a
        // branch mismatch on this convert's wire.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://example.com/foo#main"),
            ).with_get(
            "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
            "mtime: 1\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://example.com/foo\nrevision: other\n",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("became git-backed while converting"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("https://example.com/foo#other"),
            "the refusal must name the wired URL; error: {err}"
        );
    }

    #[test]
    fn confirm_convert_sync_reads_the_obsinfo_once() {
        // The URL and the commit come from one obsinfo snapshot:
        // a second GET would let a winner's wire land between
        // the URL check and the commit check, so the loser passes
        // the URL against its own repo and the commit against its
        // still-synced commit.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://example.com/foo#main"),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                &convert_obsinfo_body("abcdef1234567890abcdef1234567890abcdef12", Some("main")),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap();
        assert_eq!(
            http.whole_file_get_calls()
                .iter()
                .filter(|(url, _)| {
                    url == "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo"
                })
                .count(),
            1,
            "the confirm must read the obsinfo once"
        );
    }

    #[test]
    fn confirm_convert_sync_reads_the_meta_last() {
        // The meta is the durable wire record, so it is the
        // final read: a winner wire landing between the obsinfo
        // read and the meta read names the winner in the meta
        // and fails the confirm, instead of passing both checks
        // against the loser's pre-sync snapshot.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://example.com/foo#main"),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                &convert_obsinfo_body("abcdef1234567890abcdef1234567890abcdef12", Some("main")),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap();
        let calls = http.whole_file_get_calls();
        let obsinfo = calls
            .iter()
            .position(|(url, _)| {
                url == "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo"
            })
            .expect("the confirm must read the obsinfo");
        let meta = calls
            .iter()
            .position(|(url, _)| url == "https://api.opensuse.org/source/home:alice/foo/_meta")
            .expect("the confirm must read the meta");
        assert!(
            obsinfo < meta,
            "the meta is the durable record and must be read after the obsinfo; calls: {calls:?}"
        );
    }

    #[test]
    fn confirm_convert_sync_accepts_a_blank_meta_scmsync() {
        // A meta with an empty `<scmsync>` carries no wire, so
        // the confirm falls through to the obsinfo checks, which
        // name this convert's repo.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body(""),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                &convert_obsinfo_body("abcdef1234567890abcdef1234567890abcdef12", Some("main")),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap();
    }

    #[test]
    fn confirm_convert_sync_accepts_a_whitespace_only_meta_scmsync() {
        // A meta with a whitespace-only `<scmsync>` carries no
        // wire, so the confirm falls through to the obsinfo
        // checks, which name this convert's repo.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("   "),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                &convert_obsinfo_body("abcdef1234567890abcdef1234567890abcdef12", Some("main")),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap();
    }

    #[test]
    fn confirm_convert_sync_mismatch_names_the_pushed_head() {
        // The poll broke on a descendant H2 of the pushed head
        // H1, and the re-read commit is unrelated: the mismatch
        // must name H1 as the pushed head, not H2 — H2 is the
        // synced head the poll broke on, not the pushed head.
        let head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let newer = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let unrelated = "1111111111111111111111111111111111111111";
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://example.com/foo#main"),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                &convert_obsinfo_body(unrelated, Some("main")),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            newer,
            head,
            "https://example.com/foo#main",
            &|commit| commit == head || commit == newer,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(
            err.to_string()
                .contains("neither the pushed head aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            "unexpected error: {err}"
        );
        assert!(
            !err.to_string()
                .contains("neither the pushed head bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            "the message must not call the synced head the pushed head; error: {err}"
        );
    }

    #[test]
    fn confirm_convert_sync_refuses_when_the_meta_wire_names_another_repo() {
        // The backend rewrites `_scmsync.obsinfo` on every sync, so
        // two racing converts each confirm against the snapshot
        // naming their own repo: the obsinfo check passes for both.
        // The meta `<scmsync>` is the durable wire record — the
        // last wire wins there — so a meta naming another repo is
        // the proof this convert lost, whatever the last sync wrote.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                &convert_meta_body("https://example.com/other#main"),
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                &convert_obsinfo_body("abcdef1234567890abcdef1234567890abcdef12", Some("main")),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let err = confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("became git-backed while converting"),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("https://example.com/other#main"),
            "the refusal must name the wired repo; error: {err}"
        );
    }

    #[test]
    fn confirm_convert_sync_accepts_a_meta_without_a_scmsync() {
        // A meta without a `<scmsync>` element is not a wire to
        // another repo: the obsinfo checks below still decide, so a
        // sync record naming this convert's repo confirms.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_meta",
                "<package name=\"foo\" project=\"home:alice\"><title>Foo</title></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:alice/foo/_scmsync.obsinfo",
                &convert_obsinfo_body("abcdef1234567890abcdef1234567890abcdef12", Some("main")),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        confirm_convert_sync(
            &obs,
            "home:alice",
            "foo",
            "main",
            "abcdef1234567890abcdef1234567890abcdef12",
            "abcdef1234567890abcdef1234567890abcdef12",
            "https://example.com/foo#main",
            &|commit| commit == "abcdef1234567890abcdef1234567890abcdef12",
        )
        .unwrap();
    }
}
