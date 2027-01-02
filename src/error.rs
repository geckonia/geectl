//! The centralized error store.
//!
//! Every error geectl can produce is defined here, in one place, with a
//! stable code, a human message, a remediation, and an exit code. There is
//! exactly one exit path (the binary maps the error kind to its exit code);
//! no code anywhere else invents an exit code or a free-text error identity.
//!
//! The store exists so an agent can distinguish programmatically between
//! not-found, auth-failed, server-error, and invalid-input — the same
//! distinction the exit code and the JSON payload both carry. The error
//! path itself is tested: every kind must render to JSON and to Display
//! without panicking.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;

/// The kinds of error geectl can produce. One variant per failure mode;
/// new failure modes get a new variant here, never a free-text string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// The requested resource does not exist (OBS project/package/request).
    NotFound,
    /// Authentication failed (bad credentials, expired token, 401/403).
    AuthFailed,
    /// The server returned an error (5xx, or a 4xx that is the server's
    /// fault, not the caller's).
    ServerError,
    /// The server redirected the request (3xx) and automatic
    /// redirects are disabled: a distinct, actionable state — the
    /// resource moved, so the caller resolves it another way (a
    /// renamed repo, resolved by listing) or requests the redirect
    /// target directly — not a server error.
    Redirect,
    /// The server refused a search because the result exceeds its
    /// configured limit (HTTP 403 with a result-limit body). A
    /// distinct, actionable state: the caller narrows the search,
    /// not an auth failure — the credentials are fine.
    ResultLimitExceeded,
    /// A search matches more results than the bounded read allows
    /// (the OBS paged re-read past its page cap, or the global
    /// Gitea search past its read-back cap). A distinct, actionable
    /// state: the caller narrows the search, like the server's
    /// result limit — the credentials are fine.
    SearchTooBroad,
    /// The content exceeds the byte cap the caller set on a
    /// bounded read. A distinct, actionable state: the caller
    /// asked for at most N bytes and the content holds more, so
    /// the caller raises the cap or reads the content another way.
    ContentTooLarge,
    /// Content bytes cannot be decoded as the text they claim to
    /// be: not valid UTF-8 where UTF-8 is required, or legacy
    /// bytes no known encoding decodes without substitution. A
    /// distinct, actionable state: the caller reports or repairs
    /// the file's encoding — not a server error, and not the
    /// caller's input.
    UndecodableContent,
    /// Content is in an encoding geectl does not decode (UTF-32).
    /// Distinct from [`ErrorKind::UndecodableContent`]: the bytes
    /// are well-formed in their encoding, so the caller converts
    /// the file to a supported encoding instead of repairing it.
    UnsupportedContentEncoding,
    /// The caller's input is invalid (bad package/project name, bad flag).
    InvalidInput,
    /// A flag the target backend does not support: a per-arm flag
    /// passed to the other arm (an OBS-only flag on a Gitea ref, or
    /// the reverse). A distinct, actionable state: the flag names
    /// the backend it belongs to, so the caller drops it or scopes
    /// the call to that backend — not a malformed value, which
    /// stays `InvalidInput`.
    UnsupportedFlagForBackend,
    /// A resource with that name already exists (a fork, a repo,
    /// an open pull request for the same base). A distinct,
    /// actionable state: reuse the existing resource, or pick
    /// another name — not an invalid input and not a server error.
    AlreadyExists,
    /// A filing succeeded but a foreign duplicate stands next to
    /// the filed request: the post-create sweep found an open
    /// request for the same hop filed by someone else. Distinct
    /// from [`ErrorKind::InvalidInput`]: the filing did not fail,
    /// so a retrying caller must not file again — the request
    /// already filed. The context names the filed id first, in the
    /// stable `filed <kind> <id>:` form.
    FiledForeignDuplicate,
    /// A pinned filing created a pull request on a head other
    /// than the checked commit and closing it failed: the pull
    /// request stands open on an unchecked tree. Distinct from
    /// [`ErrorKind::FiledForeignDuplicate`]: there is no second
    /// filer and no duplicate — the filed pull request itself is
    /// the outstanding one, and a retrying caller must not file
    /// again. The context names the filed pull request first, in
    /// the stable `filed <kind> <id>:` form.
    FiledUncheckedHead,
    /// A request exceeded its bounded timeout.
    Timeout,
    /// A network error that is not a timeout (DNS, connection refused).
    NetworkError,
    /// TLS verification failed. There is no option to disable verification.
    TlsError,
    /// The configuration is invalid or a required secret is missing.
    ConfigError,
    /// No credentials are configured for the operation: a distinct,
    /// actionable state — the caller sets them (an API key, a
    /// username/password pair, a username + SSH key, or a token)
    /// and retries — not a malformed configuration, which stays
    /// `ConfigError`. The boundary is the credential's shape, not
    /// its presence: a configured credential that cannot
    /// authenticate this arm is `MissingCredentials` — Basic
    /// credentials for Gitea, or a git SSH key alone for an
    /// http(s) origin — while a credential of the right shape
    /// that names no user stays `ConfigError`: an OBS call needs
    /// a username, and a token carries none.
    MissingCredentials,
    /// The server answered 429: it is throttling requests, not
    /// failing — a retry after a wait may succeed, unlike a
    /// server fault, which stays `ServerError`.
    RateLimited,
    /// Credentials are configured for the default instance but the
    /// call targets another instance, and default credentials are
    /// never forwarded: a distinct, actionable state — the caller
    /// configures credentials for the target instance (an
    /// `[instances]` entry, or the instance's own variables),
    /// instead of reusing the default's — not a missing credential
    /// and not a malformed one.
    CredentialsNotForwarded,
    /// An internal error (a bug). The last resort, never the default.
    InternalError,
    /// A local build failed (non-zero engine exit).
    BuildFailed,
    /// A local build exceeded its bounded timeout.
    BuildTimeout,
    /// A build of the same package is already running.
    BuildInProgress,
    /// The build pulls dependencies from a foreign `home:` project.
    UntrustedProject,
    /// The package is multibuild and no flavor was given.
    MultibuildFlavorRequired,
    /// The requested architecture is not the host architecture.
    UnsupportedArch,
    /// The requested operation has no implementation on the host
    /// operating system (no periodic schedule ships there).
    UnsupportedOs,
    /// The build image could not be pulled or resolved.
    ImageUnavailable,
    /// The container runtime could not apply the cgroup limits:
    /// the memory controller is not delegated to this cgroup tree.
    CgroupUnavailable,
    /// The Linux snapshot read needs procfs mounted at `/proc`,
    /// and it is not mounted. A missing runtime dependency on
    /// the host: the gate cannot read the package, but nothing
    /// is wrong with the package or the code.
    ProcfsUnavailable,
    /// A cached package failed its hdrmd5 check after re-download.
    CacheCorrupt,
    /// A destructive operation was refused: the build root is in use.
    BuildRootInUse,
    /// The directory is not a geectl build root (no marker file).
    NotAGeectlBuildRoot,
    /// A derived cache directory resolves to a different
    /// directory than the one named: an intermediate or leaf
    /// component is a planted link to a sibling or outside tree,
    /// so the operation refuses rather than create, lock or write
    /// through it. Distinct from [`ErrorKind::CacheCorrupt`]: no
    /// cached package failed a check and deleting a cache file
    /// fixes nothing — the link redirecting the named directory
    /// is the problem.
    DerivedDirectoryRedirected,
    /// A source service run failed (a service binary exited
    /// non-zero, or its package install failed).
    ServiceFailed,
    /// A `spec-cleaner` run failed (its package install failed, or
    /// the binary exited non-zero). Distinct from
    /// [`ErrorKind::ServiceFailed`]: the fix is in the spec or the
    /// spec-cleaner inputs, not in a source service.
    SpecCleanerFailed,
    /// `pre_checkin.sh` failed in the precommit gate. Distinct
    /// from [`ErrorKind::ServiceFailed`]: the fix is in the script,
    /// not in a source service.
    PrecheckinFailed,
    /// `pre_checkin.sh` is not idempotent: it exited zero twice,
    /// but the second run changed files in the source directory.
    /// Distinct from [`ErrorKind::PrecheckinFailed`]: the script
    /// did not fail — it generated something different the second
    /// time, so a generated file was hand-edited or the script
    /// generates non-deterministically.
    PrecheckinNotIdempotent,
    /// A `.changes` validation failed (one or more V-rules), or a
    /// generation was refused (an incomplete draft must not be
    /// written). The context names the findings.
    ValidationFailed,
    /// The directory is not a geectl working copy (no recorded
    /// checkout).
    WorkingCopyNotFound,
    /// The checkout's base revision is behind the server's latest
    /// revision at commit time.
    WorkingCopyOutdated,
    /// The checkout is not in a usable state, or its recorded base
    /// coordinates disagree with its base commit. A commit lock
    /// that cannot be taken is this kind too: the checkout cannot
    /// be operated on, and the instance remediation names the lock
    /// fix. The lock has no kind of its own: the enum is public
    /// and exhaustive, and a new variant would break downstream
    /// exhaustive matches.
    WorkingCopyInconsistent,
    /// The project meta changed while it was being edited, and kept
    /// changing across every retry — the edit was not applied, so no
    /// concurrent change was overwritten.
    ProjectMetaChanged,
    /// The package meta changed while it was being edited: a field
    /// this edit changed was changed differently by a concurrent
    /// edit, or the meta kept changing across every retry — the
    /// edit was not applied, so no concurrent change was
    /// overwritten.
    PackageMetaChanged,
    /// A pre-push sanity check failed (a hook, a pushed commit,
    /// or a submodule pointer). The context names the failing
    /// check.
    PrePushCheckFailed,
    /// A merge conflict is left in the working tree.
    FileConflict,
    /// A commit was requested with nothing to commit.
    NothingToCommit,
    /// Files the commit was sending changed while the commit was
    /// running (edited in the worktree, or re-staged). The context
    /// names the files.
    CommitInputsChanged,
    /// The git binary is not on PATH. The working copy operates
    /// through git; without the binary there is no checkout.
    NoGit,
    /// The project has more repositories than the operation supports.
    /// prjconf validate/clean evaluate one buildconfig per
    /// repository and refuse past the bound instead of spinning
    /// unboundedly. The context names the count and the bound.
    TooManyRepositories,
    /// A write into a maintained product was refused: the target
    /// project is a released product (`*:Update`) or a maintenance
    /// project (`openSUSE:Maintenance`, or an incident project
    /// `openSUSE:Maintenance:<id>`). The context names the
    /// refused target and the operation.
    MaintainedProductWrite,
    /// Filing into a scmsync-fed target was refused: the target
    /// project's meta carries `<scmsync>`, so the project syncs
    /// from git and takes no submit requests. The context names
    /// the refused target.
    ScmsyncFedTarget,
    /// Filing into a target that declines the package as SLE-base
    /// or SLFO was refused: the package routes through the SLE
    /// workflow (or the Leap feature-request route) instead of a
    /// direct submit. The context names the refused target, the
    /// package, and the redirect.
    SleRoutedTarget,
    /// A write into a devel project was refused while the opt-in
    /// guard is on (`GEECTL_GUARD_DEVEL_WRITES=1`): the target
    /// project is the devel project of the package being written,
    /// and it is not a home project. The context names the refused
    /// target, the package, and the operation.
    DevelProjectWrite,
}

impl ErrorKind {
    /// Stable machine-readable code for this kind.
    pub fn code(self) -> &'static str {
        match self {
            ErrorKind::NotFound => "not_found",
            ErrorKind::AuthFailed => "auth_failed",
            ErrorKind::ServerError => "server_error",
            ErrorKind::Redirect => "redirect",
            ErrorKind::ResultLimitExceeded => "result_limit_exceeded",
            ErrorKind::SearchTooBroad => "search_too_broad",
            ErrorKind::ContentTooLarge => "content_too_large",
            ErrorKind::UndecodableContent => "undecodable_content",
            ErrorKind::UnsupportedContentEncoding => "unsupported_content_encoding",
            ErrorKind::InvalidInput => "invalid_input",
            ErrorKind::UnsupportedFlagForBackend => "unsupported_flag_for_backend",
            ErrorKind::AlreadyExists => "already_exists",
            ErrorKind::FiledForeignDuplicate => "filed_foreign_duplicate",
            ErrorKind::FiledUncheckedHead => "filed_unchecked_head",
            ErrorKind::Timeout => "timeout",
            ErrorKind::NetworkError => "network_error",
            ErrorKind::TlsError => "tls_error",
            ErrorKind::ConfigError => "config_error",
            ErrorKind::MissingCredentials => "missing_credentials",
            ErrorKind::RateLimited => "rate_limited",
            ErrorKind::CredentialsNotForwarded => "credentials_not_forwarded",
            ErrorKind::InternalError => "internal_error",
            ErrorKind::BuildFailed => "build_failed",
            ErrorKind::BuildTimeout => "build_timeout",
            ErrorKind::BuildInProgress => "build_in_progress",
            ErrorKind::UntrustedProject => "untrusted_project",
            ErrorKind::MultibuildFlavorRequired => "multibuild_flavor_required",
            ErrorKind::UnsupportedArch => "unsupported_arch",
            ErrorKind::UnsupportedOs => "unsupported_os",
            ErrorKind::ImageUnavailable => "image_unavailable",
            ErrorKind::CgroupUnavailable => "cgroup_unavailable",
            ErrorKind::ProcfsUnavailable => "procfs_unavailable",
            ErrorKind::CacheCorrupt => "cache_corrupt",
            ErrorKind::BuildRootInUse => "build_root_in_use",
            ErrorKind::NotAGeectlBuildRoot => "not_a_geectl_build_root",
            ErrorKind::DerivedDirectoryRedirected => "derived_directory_redirected",
            ErrorKind::ServiceFailed => "service_failed",
            ErrorKind::SpecCleanerFailed => "spec_cleaner_failed",
            ErrorKind::PrecheckinFailed => "precheckin_failed",
            ErrorKind::PrecheckinNotIdempotent => "precheckin_not_idempotent",
            ErrorKind::ValidationFailed => "validation_failed",
            ErrorKind::WorkingCopyNotFound => "working_copy_not_found",
            ErrorKind::WorkingCopyOutdated => "working_copy_outdated",
            ErrorKind::WorkingCopyInconsistent => "working_copy_inconsistent",
            ErrorKind::ProjectMetaChanged => "project_meta_changed",
            ErrorKind::PackageMetaChanged => "package_meta_changed",
            ErrorKind::PrePushCheckFailed => "pre_push_check_failed",
            ErrorKind::FileConflict => "file_conflict",
            ErrorKind::NothingToCommit => "nothing_to_commit",
            ErrorKind::CommitInputsChanged => "commit_inputs_changed",
            ErrorKind::NoGit => "no_git",
            ErrorKind::TooManyRepositories => "too_many_repositories",
            ErrorKind::MaintainedProductWrite => "maintained_product_write",
            ErrorKind::ScmsyncFedTarget => "scmsync_fed_target",
            ErrorKind::SleRoutedTarget => "sle_routed_target",
            ErrorKind::DevelProjectWrite => "devel_project_write",
        }
    }

    /// The kind a stable code names, the inverse of `code`:
    /// the validator-crate seam carries the code across and maps
    /// it back here, so no second kind table exists.
    pub fn from_code(code: &str) -> Option<ErrorKind> {
        match code {
            "not_found" => Some(ErrorKind::NotFound),
            "auth_failed" => Some(ErrorKind::AuthFailed),
            "server_error" => Some(ErrorKind::ServerError),
            "redirect" => Some(ErrorKind::Redirect),
            "result_limit_exceeded" => Some(ErrorKind::ResultLimitExceeded),
            "search_too_broad" => Some(ErrorKind::SearchTooBroad),
            "content_too_large" => Some(ErrorKind::ContentTooLarge),
            "undecodable_content" => Some(ErrorKind::UndecodableContent),
            "unsupported_content_encoding" => Some(ErrorKind::UnsupportedContentEncoding),
            "invalid_input" => Some(ErrorKind::InvalidInput),
            "unsupported_flag_for_backend" => Some(ErrorKind::UnsupportedFlagForBackend),
            "already_exists" => Some(ErrorKind::AlreadyExists),
            "filed_foreign_duplicate" => Some(ErrorKind::FiledForeignDuplicate),
            "filed_unchecked_head" => Some(ErrorKind::FiledUncheckedHead),
            "timeout" => Some(ErrorKind::Timeout),
            "network_error" => Some(ErrorKind::NetworkError),
            "tls_error" => Some(ErrorKind::TlsError),
            "config_error" => Some(ErrorKind::ConfigError),
            "missing_credentials" => Some(ErrorKind::MissingCredentials),
            "rate_limited" => Some(ErrorKind::RateLimited),
            "credentials_not_forwarded" => Some(ErrorKind::CredentialsNotForwarded),
            "internal_error" => Some(ErrorKind::InternalError),
            "build_failed" => Some(ErrorKind::BuildFailed),
            "build_timeout" => Some(ErrorKind::BuildTimeout),
            "build_in_progress" => Some(ErrorKind::BuildInProgress),
            "untrusted_project" => Some(ErrorKind::UntrustedProject),
            "multibuild_flavor_required" => Some(ErrorKind::MultibuildFlavorRequired),
            "unsupported_arch" => Some(ErrorKind::UnsupportedArch),
            "unsupported_os" => Some(ErrorKind::UnsupportedOs),
            "image_unavailable" => Some(ErrorKind::ImageUnavailable),
            "cgroup_unavailable" => Some(ErrorKind::CgroupUnavailable),
            "procfs_unavailable" => Some(ErrorKind::ProcfsUnavailable),
            "cache_corrupt" => Some(ErrorKind::CacheCorrupt),
            "build_root_in_use" => Some(ErrorKind::BuildRootInUse),
            "not_a_geectl_build_root" => Some(ErrorKind::NotAGeectlBuildRoot),
            "derived_directory_redirected" => Some(ErrorKind::DerivedDirectoryRedirected),
            "service_failed" => Some(ErrorKind::ServiceFailed),
            "spec_cleaner_failed" => Some(ErrorKind::SpecCleanerFailed),
            "precheckin_failed" => Some(ErrorKind::PrecheckinFailed),
            "precheckin_not_idempotent" => Some(ErrorKind::PrecheckinNotIdempotent),
            "validation_failed" => Some(ErrorKind::ValidationFailed),
            "working_copy_not_found" => Some(ErrorKind::WorkingCopyNotFound),
            "working_copy_outdated" => Some(ErrorKind::WorkingCopyOutdated),
            "working_copy_inconsistent" => Some(ErrorKind::WorkingCopyInconsistent),
            "project_meta_changed" => Some(ErrorKind::ProjectMetaChanged),
            "package_meta_changed" => Some(ErrorKind::PackageMetaChanged),
            "pre_push_check_failed" => Some(ErrorKind::PrePushCheckFailed),
            "file_conflict" => Some(ErrorKind::FileConflict),
            "nothing_to_commit" => Some(ErrorKind::NothingToCommit),
            "commit_inputs_changed" => Some(ErrorKind::CommitInputsChanged),
            "no_git" => Some(ErrorKind::NoGit),
            "too_many_repositories" => Some(ErrorKind::TooManyRepositories),
            "maintained_product_write" => Some(ErrorKind::MaintainedProductWrite),
            "scmsync_fed_target" => Some(ErrorKind::ScmsyncFedTarget),
            "sle_routed_target" => Some(ErrorKind::SleRoutedTarget),
            "devel_project_write" => Some(ErrorKind::DevelProjectWrite),
            _ => None,
        }
    }

    /// What happened, in one sentence.
    pub fn message(self) -> &'static str {
        match self {
            ErrorKind::NotFound => "the requested resource does not exist",
            ErrorKind::AuthFailed => "authentication failed",
            ErrorKind::ServerError => "the server returned an error",
            ErrorKind::Redirect => "the server redirected the request",
            ErrorKind::ResultLimitExceeded => {
                "the search returned more results than the server allows"
            }
            ErrorKind::SearchTooBroad => {
                "the search matches more results than the bounded read allows"
            }
            ErrorKind::ContentTooLarge => "the content exceeds the requested byte cap",
            ErrorKind::UndecodableContent => "the content cannot be decoded as text",
            ErrorKind::UnsupportedContentEncoding => "the content encoding is not supported",
            ErrorKind::InvalidInput => "the input is invalid",
            ErrorKind::UnsupportedFlagForBackend => "the flag is not supported on this backend",
            ErrorKind::AlreadyExists => "the resource already exists",
            ErrorKind::FiledForeignDuplicate => {
                "the request filed but a foreign duplicate stands next to it"
            }
            ErrorKind::FiledUncheckedHead => {
                "the pull request filed on an unchecked head and closing it failed"
            }
            ErrorKind::Timeout => "the request timed out",
            ErrorKind::NetworkError => "a network error occurred",
            ErrorKind::TlsError => "TLS verification failed",
            ErrorKind::ConfigError => "the configuration is invalid",
            ErrorKind::MissingCredentials => "no credentials are configured",
            ErrorKind::RateLimited => "the server is rate-limiting requests",
            ErrorKind::CredentialsNotForwarded => {
                "the configured credentials belong to another instance and are never forwarded"
            }
            ErrorKind::InternalError => "an internal error occurred",
            ErrorKind::BuildFailed => "the local build failed",
            ErrorKind::BuildTimeout => "the local build timed out",
            ErrorKind::BuildInProgress => "a build of this package is already running",
            ErrorKind::UntrustedProject => "the build pulls dependencies from an untrusted project",
            ErrorKind::MultibuildFlavorRequired => {
                "the package is multibuild and no flavor was given"
            }
            ErrorKind::UnsupportedArch => "the requested architecture is not the host architecture",
            ErrorKind::UnsupportedOs => "the host operating system is not supported",
            ErrorKind::ImageUnavailable => "the build image could not be pulled or resolved",
            ErrorKind::CgroupUnavailable => {
                "the container runtime could not apply the cgroup limits"
            }
            ErrorKind::ProcfsUnavailable => "procfs is not mounted at /proc",
            ErrorKind::CacheCorrupt => "a cached package failed its hdrmd5 check",
            ErrorKind::BuildRootInUse => "the build root is in use",
            ErrorKind::NotAGeectlBuildRoot => "the directory is not a geectl build root",
            ErrorKind::DerivedDirectoryRedirected => {
                "a derived directory resolves to a different directory than the one named"
            }
            ErrorKind::ServiceFailed => "a source service failed",
            ErrorKind::SpecCleanerFailed => "spec-cleaner failed",
            ErrorKind::PrecheckinFailed => "pre_checkin.sh failed",
            ErrorKind::PrecheckinNotIdempotent => {
                "pre_checkin.sh is not idempotent: a second run changed files"
            }
            ErrorKind::ValidationFailed => "the validation failed",
            ErrorKind::WorkingCopyNotFound => "the directory is not a geectl working copy",
            ErrorKind::WorkingCopyOutdated => "the checkout's base revision is behind the server",
            ErrorKind::WorkingCopyInconsistent => "the checkout is not in a usable state",
            ErrorKind::ProjectMetaChanged => "the project meta changed while it was being edited",
            ErrorKind::PackageMetaChanged => "the package meta changed while it was being edited",
            ErrorKind::PrePushCheckFailed => "a pre-push sanity check failed",
            ErrorKind::FileConflict => "a merge conflict is left in the working tree",
            ErrorKind::NothingToCommit => "there is nothing to commit",
            ErrorKind::CommitInputsChanged => "files changed during the commit",
            ErrorKind::NoGit => "the git binary is not on PATH",
            ErrorKind::TooManyRepositories => {
                "the project has more repositories than the operation supports"
            }
            ErrorKind::MaintainedProductWrite => "writing into a maintained product is refused",
            ErrorKind::ScmsyncFedTarget => "filing into a scmsync-fed target is refused",
            ErrorKind::SleRoutedTarget => {
                "filing an SLE-base or SLFO package into the target is refused"
            }
            ErrorKind::DevelProjectWrite => "writing directly into a devel project is refused",
        }
    }

    /// What the caller should do about it.
    pub fn remediation(self) -> &'static str {
        match self {
            ErrorKind::NotFound => "check the project, package, or request name and retry",
            ErrorKind::AuthFailed => {
                "check the credentials (environment variables or mounted secret file) and retry"
            }
            ErrorKind::ServerError => "retry later; if it persists, the server is at fault",
            ErrorKind::Redirect => {
                "automatic redirects are disabled; request the redirect target directly"
            }
            ErrorKind::ResultLimitExceeded => {
                "narrow the search (fewer states, a project or package filter), or fetch ids only via the /search/.../id endpoint"
            }
            ErrorKind::SearchTooBroad => {
                "narrow the search (fewer states, a creator, or a reviewer) and retry"
            }
            ErrorKind::ContentTooLarge => {
                "the file is larger than the requested cap; raise the cap or read the file another way"
            }
            ErrorKind::UndecodableContent => {
                "fix the file encoding (UTF-8, or a legacy encoding for a .changes file) and retry"
            }
            ErrorKind::UnsupportedContentEncoding => "convert the file to UTF-8 and retry",
            ErrorKind::InvalidInput => "fix the input and retry; see --help for the expected form",
            ErrorKind::UnsupportedFlagForBackend => {
                "drop the flag, or scope the call to the backend that supports it"
            }
            ErrorKind::AlreadyExists => {
                "reuse the existing resource, or pick another name and retry"
            }
            ErrorKind::FiledForeignDuplicate => {
                "decline the new request or coordinate with the other filer; do not retry the filing, it already filed"
            }
            ErrorKind::FiledUncheckedHead => {
                "close the named pull request or check its head before relying on it; do not retry the filing, it already filed"
            }
            ErrorKind::Timeout => "retry; if it persists, the server may be slow or unreachable",
            ErrorKind::NetworkError => "check the network and the server address, then retry",
            ErrorKind::TlsError => {
                "do not disable verification; check the server certificate and the trust store"
            }
            ErrorKind::ConfigError => {
                "check the configuration (flag, environment variable, or config file) and retry"
            }
            ErrorKind::MissingCredentials => "configure credentials and retry",
            ErrorKind::RateLimited => "wait and retry",
            ErrorKind::CredentialsNotForwarded => {
                "configure credentials for this instance — an [instances] entry, or the instance's own variables — never the default instance's"
            }
            ErrorKind::InternalError => "this is a bug; report it with the error code",
            ErrorKind::BuildFailed => {
                "read the build log at the recorded path; fix the failure and retry, passing --clean after a failure"
            }
            ErrorKind::BuildTimeout => {
                "raise the timeout for big packages; the partial log is preserved at the recorded path"
            }
            ErrorKind::BuildInProgress => "wait for the running build to finish, then retry",
            ErrorKind::UntrustedProject => {
                "only the caller's own home: project and non-home: projects are trusted; a foreign home: project's packages run code in the build root; pass --trust-all-projects to allow them"
            }
            ErrorKind::MultibuildFlavorRequired => {
                "pass one flavor; one invocation builds one flavor"
            }
            ErrorKind::UnsupportedArch => {
                "build it on the server with the build leaves; the submit is not blocked on the build result — the result is visible on the submission and checked at the accepting step"
            }
            ErrorKind::UnsupportedOs => {
                "the periodic schedule ships only on Linux, macOS and Windows"
            }
            ErrorKind::ImageUnavailable => "check the network and the image name, then retry",
            ErrorKind::CgroupUnavailable => {
                "enable the memory controller for the user slice (systemctl set-property user.slice MemoryAccounting=yes), then retry; the memory limit is skipped when the controller is not delegated"
            }
            ErrorKind::ProcfsUnavailable => {
                "mount procfs at /proc (mount -t proc proc /proc) and retry"
            }
            ErrorKind::CacheCorrupt => {
                "the file is re-downloaded once, then refused; delete the cache file and retry"
            }
            ErrorKind::BuildRootInUse => {
                "wait for the running build, then retry the destructive operation"
            }
            ErrorKind::NotAGeectlBuildRoot => {
                "pass a directory created by a geectl build (it carries the marker file)"
            }
            ErrorKind::DerivedDirectoryRedirected => {
                "remove the link redirecting the named directory — not its target — then retry"
            }
            ErrorKind::ServiceFailed => {
                "read the failing service's output in the run record; fix the service or its inputs and retry"
            }
            ErrorKind::SpecCleanerFailed => {
                "read spec-cleaner's output in the result; fix the spec or the spec-cleaner inputs and retry"
            }
            ErrorKind::PrecheckinFailed => {
                "read the script's output in the run record; fix pre_checkin.sh and retry"
            }
            ErrorKind::PrecheckinNotIdempotent => {
                "make pre_checkin.sh idempotent — a generated file must be identical after the second run; never hand-edit a generated file"
            }
            ErrorKind::ValidationFailed => "fix the findings and retry",
            ErrorKind::WorkingCopyNotFound => {
                "run checkout PROJECT PACKAGE first; it creates the checkout under the current directory"
            }
            ErrorKind::WorkingCopyOutdated => {
                "run update to rebase onto the latest base, then retry the commit"
            }
            ErrorKind::WorkingCopyInconsistent => {
                "check the checkout out again into a fresh directory; a fresh checkout replaces repair, and any local edits and unpushed commits in this checkout are lost"
            }
            ErrorKind::ProjectMetaChanged => {
                "retry the operation — the meta changed under the edit, so the change was not applied"
            }
            ErrorKind::PackageMetaChanged => {
                "retry the operation — the meta changed under the edit, so the change was not applied"
            }
            ErrorKind::PrePushCheckFailed => "fix the named check and retry the commit",
            ErrorKind::FileConflict => {
                "resolve the conflicted files, then run resolve to mark them resolved"
            }
            ErrorKind::NothingToCommit => {
                "stage a change with add first, or check status for what is staged"
            }
            ErrorKind::CommitInputsChanged => "run the commit again; no revision landed",
            ErrorKind::NoGit => "install git and retry",
            ErrorKind::TooManyRepositories => "split the repositories across smaller projects",
            ErrorKind::MaintainedProductWrite => {
                "branch the package with maintenance maintenance-branch and file it with request file-maintenance-incident instead of writing into the maintained product"
            }
            ErrorKind::ScmsyncFedTarget => {
                "file against the git source the target syncs from instead; a scmsync-fed project takes no submit requests"
            }
            ErrorKind::SleRoutedTarget => {
                "submit through the SLE workflow to the SLE project, or open a Leap feature request for an SLFO package, instead of filing directly"
            }
            ErrorKind::DevelProjectWrite => {
                "branch the package into your home project and file it from there, or bypass the guard to write into the devel project directly"
            }
        }
    }

    /// The process exit code for this kind. Distinct per kind, so a caller
    /// can implement retry-on-transient vs fail-fast-on-input policy.
    pub fn exit_code(self) -> i32 {
        match self {
            ErrorKind::InternalError => 1,
            ErrorKind::InvalidInput => 2,
            ErrorKind::UnsupportedFlagForBackend => 38,
            ErrorKind::NotFound => 3,
            ErrorKind::AuthFailed => 4,
            ErrorKind::Timeout => 5,
            ErrorKind::ServerError => 6,
            ErrorKind::Redirect => 45,
            ErrorKind::ResultLimitExceeded => 23,
            ErrorKind::SearchTooBroad => 39,
            // Exit 48 and 49 are the forward-check outcome codes
            // (see the reserve test below) and 17 and 29 belonged
            // to removed kinds and are never reused.
            ErrorKind::ContentTooLarge => 54,
            ErrorKind::UndecodableContent => 55,
            ErrorKind::UnsupportedContentEncoding => 56,
            ErrorKind::NetworkError => 7,
            ErrorKind::TlsError => 8,
            ErrorKind::ConfigError => 9,
            ErrorKind::MissingCredentials => 51,
            ErrorKind::RateLimited => 52,
            ErrorKind::CredentialsNotForwarded => 50,
            ErrorKind::AlreadyExists => 10,
            ErrorKind::FiledForeignDuplicate => 47,
            ErrorKind::FiledUncheckedHead => 57,
            ErrorKind::BuildFailed => 11,
            ErrorKind::BuildTimeout => 12,
            ErrorKind::BuildInProgress => 13,
            ErrorKind::UntrustedProject => 14,
            ErrorKind::MultibuildFlavorRequired => 15,
            ErrorKind::UnsupportedArch => 16,
            // Exit 17 is unused: it belonged to a removed kind and
            // is never reused.
            ErrorKind::ImageUnavailable => 18,
            ErrorKind::CgroupUnavailable => 44,
            ErrorKind::ProcfsUnavailable => 53,
            ErrorKind::CacheCorrupt => 19,
            ErrorKind::BuildRootInUse => 20,
            ErrorKind::NotAGeectlBuildRoot => 21,
            ErrorKind::DerivedDirectoryRedirected => 58,
            ErrorKind::ServiceFailed => 22,
            ErrorKind::SpecCleanerFailed => 36,
            ErrorKind::PrecheckinFailed => 37,
            ErrorKind::PrecheckinNotIdempotent => 41,
            ErrorKind::ValidationFailed => 24,
            ErrorKind::WorkingCopyNotFound => 25,
            ErrorKind::WorkingCopyOutdated => 26,
            ErrorKind::WorkingCopyInconsistent => 27,
            ErrorKind::ProjectMetaChanged => 46,
            ErrorKind::PackageMetaChanged => 60,
            ErrorKind::PrePushCheckFailed => 34,
            ErrorKind::FileConflict => 28,
            // Exit 29 is unused: it belonged to a removed kind and
            // is never reused.
            ErrorKind::NothingToCommit => 30,
            ErrorKind::CommitInputsChanged => 35,
            ErrorKind::NoGit => 31,
            ErrorKind::TooManyRepositories => 32,
            ErrorKind::UnsupportedOs => 33,
            ErrorKind::MaintainedProductWrite => 40,
            ErrorKind::ScmsyncFedTarget => 42,
            ErrorKind::SleRoutedTarget => 59,
            ErrorKind::DevelProjectWrite => 43,
        }
    }

    /// Every kind, for the exhaustive render test.
    pub fn all() -> &'static [ErrorKind] {
        &[
            ErrorKind::NotFound,
            ErrorKind::AuthFailed,
            ErrorKind::ServerError,
            ErrorKind::Redirect,
            ErrorKind::ResultLimitExceeded,
            ErrorKind::SearchTooBroad,
            ErrorKind::ContentTooLarge,
            ErrorKind::UndecodableContent,
            ErrorKind::UnsupportedContentEncoding,
            ErrorKind::InvalidInput,
            ErrorKind::UnsupportedFlagForBackend,
            ErrorKind::AlreadyExists,
            ErrorKind::FiledForeignDuplicate,
            ErrorKind::FiledUncheckedHead,
            ErrorKind::Timeout,
            ErrorKind::NetworkError,
            ErrorKind::TlsError,
            ErrorKind::ConfigError,
            ErrorKind::MissingCredentials,
            ErrorKind::RateLimited,
            ErrorKind::CredentialsNotForwarded,
            ErrorKind::InternalError,
            ErrorKind::BuildFailed,
            ErrorKind::BuildTimeout,
            ErrorKind::BuildInProgress,
            ErrorKind::UntrustedProject,
            ErrorKind::MultibuildFlavorRequired,
            ErrorKind::UnsupportedArch,
            ErrorKind::ImageUnavailable,
            ErrorKind::CgroupUnavailable,
            ErrorKind::ProcfsUnavailable,
            ErrorKind::CacheCorrupt,
            ErrorKind::BuildRootInUse,
            ErrorKind::NotAGeectlBuildRoot,
            ErrorKind::DerivedDirectoryRedirected,
            ErrorKind::ServiceFailed,
            ErrorKind::SpecCleanerFailed,
            ErrorKind::PrecheckinFailed,
            ErrorKind::PrecheckinNotIdempotent,
            ErrorKind::ValidationFailed,
            ErrorKind::WorkingCopyNotFound,
            ErrorKind::WorkingCopyOutdated,
            ErrorKind::WorkingCopyInconsistent,
            ErrorKind::ProjectMetaChanged,
            ErrorKind::PackageMetaChanged,
            ErrorKind::PrePushCheckFailed,
            ErrorKind::FileConflict,
            ErrorKind::NothingToCommit,
            ErrorKind::CommitInputsChanged,
            ErrorKind::NoGit,
            ErrorKind::TooManyRepositories,
            ErrorKind::UnsupportedOs,
            ErrorKind::MaintainedProductWrite,
            ErrorKind::ScmsyncFedTarget,
            ErrorKind::SleRoutedTarget,
            ErrorKind::DevelProjectWrite,
        ]
    }
}

/// A geectl error: a kind from the store plus the context of this instance
/// (what resource, what request). The context is data, never a second
/// error identity — callers match on `kind`, not on the context string.
#[derive(Debug, Clone)]
pub struct GeectlError {
    pub kind: ErrorKind,
    /// Context for this instance (e.g. the URL, the package name). May be
    /// empty. Never contains a credential. A malformed server response
    /// may carry a bounded, redacted preview of what was received
    /// (see `debug::format_body_preview`), so the failure is
    /// diagnosable; never an unbounded document.
    /// `to_json()` omits it when empty; there is no serde field attribute
    /// here because `Serialize` is implemented manually (see below).
    pub context: String,
    /// The remediation for this instance: the one action that
    /// fixes this failure, when it is known. `None` falls back to
    /// the kind's generic remediation. Set only when the instance
    /// knows better than the kind — a refusal that names the exact
    /// command that unblocks it, for example. Never contains a
    /// credential. Rendered as the single `remediation` line in
    /// text and the `remediation` field in JSON, never alongside
    /// the kind's generic line.
    pub remediation: Option<String>,
    /// What this failure says about whether the mutation
    /// landed, when it says anything at all. One value only: a
    /// request either may have applied, is proven to have
    /// created the resource, or definitively did not apply —
    /// never more than one, so no consumer ever has to pick a
    /// precedence between them. Rendered in the JSON payload
    /// (`may_have_applied` / `creation_proven` /
    /// `definitively_not_applied`, only when set) so an agent
    /// deciding whether to retry reads the outcome as data,
    /// not from the context string.
    mutation_signal: MutationSignal,
    /// The blocking reasons behind a delete-guard refusal, one
    /// entry per blocker: a guard that refuses names every reason
    /// it found, and the error carries them as structured data so
    /// callers (and tests) can tell the arms apart without
    /// matching the rendered message. Empty for every other
    /// error. An in-process signal — never part of the JSON
    /// payload or the display text.
    pub refusal_blockers: Vec<String>,
    /// A failed submitted-record write whose recovery clear also
    /// failed: the checkout may still carry the previously
    /// recorded submission, so the caller warns that the record
    /// is unsafe instead of reporting only the write failure.
    /// Set only by the submitted-record writers. An in-process
    /// signal — never part of the JSON payload or the display
    /// text.
    pub stale_submitted_record: bool,
    /// In-process signal bits for the expanded-listing outcomes
    /// a caller tells apart without matching the rendered
    /// message; never part of the JSON payload or the display
    /// text. Packed in one byte beside
    /// `stale_submitted_record`: the error rides in `Result`
    /// everywhere, and a bool per signal grows it past the
    /// large-error threshold. The bits: an expanded listing
    /// whose link did not resolve (set only by the
    /// expanded-listing check) and a pinned expanded listing
    /// that does not bind to the revision its read pinned (set
    /// only by the expanded-listing check on a pinned read:
    /// the pin check, and the stage-identity check when a pin
    /// was supplied).
    signals: u8,
    /// The HTTP status that produced this error, when it came from
    /// an HTTP response — the typed datum that distinguishes
    /// statuses sharing one kind (a 401 from a 403 under
    /// `AuthFailed`). `None` when the error did not come from an
    /// HTTP response, or the status is not recorded. Callers match
    /// on this, never on the context string, which only happens to
    /// carry the code in its message. Rendered in the JSON
    /// payload as `status` when recorded.
    pub status: Option<u16>,
    /// What the response that produced this error said about
    /// retrying: no `Retry-After`, a named wait, or a header
    /// present but unusable. The distinction rides the error
    /// so a caller with its own retry cadence (changestate,
    /// the convert poll) enforces the same no-retry decision
    /// the transport made instead of re-issuing sooner than
    /// the server asked. Rendered in the JSON payload as
    /// `retry_after_seconds` (rounded up, so the rendered wait
    /// is never shorter than the server named) or
    /// `retry_after_unusable` when the header was present but
    /// unreadable.
    pub retry_after: RetryAfterSignal,
}

/// What a response's `Retry-After` header says: absent, a
/// named wait, or present but unusable (HTTP-date form,
/// malformed). Unusable is not absent: the server asked for
/// a wait we cannot read, so retrying on blind backoff
/// could re-ask sooner than asked — it fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RetryAfterSignal {
    #[default]
    Absent,
    Wait(Duration),
    Unusable,
}

impl RetryAfterSignal {
    /// The named wait, when the header named a usable one.
    pub fn wait(self) -> Option<Duration> {
        match self {
            RetryAfterSignal::Wait(wait) => Some(wait),
            _ => None,
        }
    }

    /// Combine two legs' signals (a POST and its read-back):
    /// the longer named wait wins, and an unusable header on
    /// either leg dominates — its unread wait could exceed
    /// the other leg's named one, so no wait is claimed.
    pub fn combine(self, other: RetryAfterSignal) -> RetryAfterSignal {
        match (self, other) {
            (RetryAfterSignal::Unusable, _) | (_, RetryAfterSignal::Unusable) => {
                RetryAfterSignal::Unusable
            }
            (RetryAfterSignal::Wait(a), RetryAfterSignal::Wait(b)) => {
                RetryAfterSignal::Wait(a.max(b))
            }
            (RetryAfterSignal::Wait(wait), RetryAfterSignal::Absent)
            | (RetryAfterSignal::Absent, RetryAfterSignal::Wait(wait)) => {
                RetryAfterSignal::Wait(wait)
            }
            (RetryAfterSignal::Absent, RetryAfterSignal::Absent) => RetryAfterSignal::Absent,
        }
    }
}

/// Whether a failed mutating request left anything behind.
/// One value only, so the outcomes can never both be set on
/// one error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MutationSignal {
    /// No signal: the failure says nothing about whether the
    /// mutation landed (or the request never went out).
    None,
    /// The request may have applied although its response was
    /// lost: a mutating call that failed at the transport, so
    /// the caller cannot tell whether the mutation landed. Set
    /// only where the request was actually sent.
    MayHaveApplied,
    /// The resource was created and the error already carries
    /// the delete-and-rerun remedy (a generate read-back
    /// failure: the create answered 201, the read-back failed).
    /// The caller returns it as-is, never wraps it again or
    /// downgrades it to "may have been created".
    CreationProven,
    /// The mutation definitively did not apply: the server
    /// answered with a refusal document, or the write was
    /// refused before anything was sent. The kind alone
    /// cannot say this — a refusal document and a pre-write
    /// refusal both read as `ServerError`, which the
    /// ambiguous classification would otherwise claim may
    /// have landed.
    DefinitivelyNotApplied,
}

/// Signal bit: an expanded listing whose link did not resolve.
const SIGNAL_UNRESOLVED_LINK: u8 = 1 << 0;
/// Signal bit: a pinned expanded listing that does not bind to
/// the revision its read pinned.
const SIGNAL_EXPANSION_BINDING_MISMATCH: u8 = 1 << 1;

impl GeectlError {
    pub fn new(kind: ErrorKind, context: impl Into<String>) -> Self {
        GeectlError {
            kind,
            context: context.into(),
            remediation: None,
            mutation_signal: MutationSignal::None,
            refusal_blockers: Vec::new(),
            stale_submitted_record: false,
            signals: 0,
            status: None,
            retry_after: RetryAfterSignal::Absent,
        }
    }

    /// Attach the HTTP status that produced this error. The
    /// transport attaches it when mapping a non-2xx response, so
    /// a caller can tell a 403 permission refusal from a 401 bad
    /// token without parsing the context string.
    pub fn with_status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }

    /// Attach the HTTP status when there is one; `None` leaves
    /// the error without a recorded status. The shape
    /// error-wrapping call sites use to carry a wrapped error's
    /// status through a new context.
    pub fn with_status_opt(mut self, status: Option<u16>) -> Self {
        self.status = status;
        self
    }

    /// The HTTP status that produced this error, when recorded.
    pub fn status(&self) -> Option<u16> {
        self.status
    }

    /// Attach the full `Retry-After` signal, preserving the
    /// absent-versus-unusable distinction a wrapping call
    /// site must not collapse.
    pub fn with_retry_after_signal(mut self, signal: RetryAfterSignal) -> Self {
        self.retry_after = signal;
        self
    }

    /// The `Retry-After` wait the server named, when usable.
    pub fn retry_after(&self) -> Option<Duration> {
        self.retry_after.wait()
    }

    /// The full `Retry-After` signal the response carried.
    pub fn retry_after_signal(&self) -> RetryAfterSignal {
        self.retry_after
    }

    /// Attach this instance's remediation: the one action that
    /// fixes this failure. It replaces the kind's generic
    /// remediation in both renderings; the generic line never
    /// prints alongside it.
    pub fn with_remediation(self, remediation: impl Into<String>) -> Self {
        self.with_remediation_opt(Some(remediation.into()))
    }

    /// Attach this instance's remediation when there is one;
    /// `None` keeps the kind's generic remediation. The shape
    /// error-wrapping call sites use to carry a wrapped error's
    /// remediation through a new context.
    pub fn with_remediation_opt(mut self, remediation: Option<String>) -> Self {
        self.remediation = remediation;
        self
    }

    /// Mark this error as one whose mutating request may have
    /// applied although its response was lost. The caller that
    /// sent the request sets this; a failure before the request
    /// leaves it false. Setting it clears any other mutation
    /// signal: they are one value, never both.
    pub fn with_may_have_applied(mut self) -> Self {
        self.mutation_signal = MutationSignal::MayHaveApplied;
        self
    }

    /// Whether the failed request may have applied server-side.
    pub fn may_have_applied(&self) -> bool {
        self.mutation_signal == MutationSignal::MayHaveApplied
    }

    /// Whether this failure of a mutating request is ambiguous:
    /// the mutation may have applied although the call failed.
    /// The transport does not flag an ordinary 5xx, timeout, or
    /// lost response with may-have-applied — only an unsigned
    /// Signature refusal carries the flag — so the outcome is
    /// classified by status and kind: a 5xx, or a server,
    /// timeout, or network failure (which also covers a
    /// malformed success body read as a server error), may
    /// have landed. A definitive refusal (a 4xx, an auth
    /// failure, a rate limit) is not ambiguous, and neither
    /// is a failure stamped definitively not applied,
    /// whatever its kind or status: the stamp is proof the
    /// mutation did not land, where the kind only suggests
    /// it may have. Callers that act on the distinction
    /// stamp the returned error with
    /// [`GeectlError::with_may_have_applied`] or
    /// [`GeectlError::with_definitively_not_applied`] so the
    /// outcome rides as data, not only as this
    /// classification.
    pub fn is_ambiguous_mutation_failure(&self) -> bool {
        !self.definitively_not_applied()
            && (self.may_have_applied()
                || matches!(self.status(), Some(500..=599))
                || matches!(
                    self.kind(),
                    ErrorKind::ServerError | ErrorKind::Timeout | ErrorKind::NetworkError
                ))
    }

    /// Mark this error as one whose mutation definitively
    /// did not apply: the server answered with a refusal
    /// document, or the write was refused before anything
    /// was sent. Setting it clears any other mutation
    /// signal: they are one value, never both.
    pub fn with_definitively_not_applied(mut self) -> Self {
        self.mutation_signal = MutationSignal::DefinitivelyNotApplied;
        self
    }

    /// Whether this error proves the mutation did not apply.
    pub fn definitively_not_applied(&self) -> bool {
        self.mutation_signal == MutationSignal::DefinitivelyNotApplied
    }

    /// Mark this error as one that already proves the resource was
    /// created and already carries the remedy (a generate
    /// read-back failure). Setting it clears any other mutation
    /// signal: they are one value, never both.
    pub fn with_creation_proven(mut self) -> Self {
        self.mutation_signal = MutationSignal::CreationProven;
        self
    }

    /// Whether this error already proves the resource was created.
    pub fn creation_proven(&self) -> bool {
        self.mutation_signal == MutationSignal::CreationProven
    }

    /// Attach the blocking reasons behind a delete-guard
    /// refusal, one entry per blocker.
    pub fn with_refusal_blockers(mut self, blockers: Vec<String>) -> Self {
        self.refusal_blockers = blockers;
        self
    }

    /// The blocking reasons behind a delete-guard refusal, when
    /// this error is one; empty otherwise.
    pub fn refusal_blockers(&self) -> &[String] {
        &self.refusal_blockers
    }

    /// Mark this error as one whose submitted-record write failed
    /// and whose recovery clear failed too, so the previously
    /// recorded submission may still be present.
    pub fn with_stale_submitted_record(mut self) -> Self {
        self.stale_submitted_record = true;
        self
    }

    /// Whether the failed write left a possibly-stale submitted
    /// record behind because the recovery clear also failed.
    pub fn stale_submitted_record(&self) -> bool {
        self.stale_submitted_record
    }

    /// Mark this error as an expanded listing whose link did
    /// not resolve. Only the expanded-listing check sets it, on
    /// its link-error and residual-`_link` arms.
    pub fn with_unresolved_link(mut self) -> Self {
        self.signals |= SIGNAL_UNRESOLVED_LINK;
        self
    }

    /// Whether this error is an expanded listing whose link did
    /// not resolve.
    pub fn unresolved_link(&self) -> bool {
        self.signals & SIGNAL_UNRESOLVED_LINK != 0
    }

    /// Mark this error as a pinned expanded listing that does
    /// not bind to the revision its read pinned. Only the
    /// expanded-listing check sets it, on a pinned read: the
    /// pin check, and the stage-identity check when a pin was
    /// supplied.
    pub fn with_expansion_binding_mismatch(mut self) -> Self {
        self.signals |= SIGNAL_EXPANSION_BINDING_MISMATCH;
        self
    }

    /// Whether this error is a pinned expanded listing that
    /// does not bind to the revision its read pinned.
    pub fn expansion_binding_mismatch(&self) -> bool {
        self.signals & SIGNAL_EXPANSION_BINDING_MISMATCH != 0
    }

    /// Re-wrap this error in a new context, keeping everything
    /// else: the new context names the failure, the remediation
    /// still names the fix, and the mutation signal and refusal
    /// blockers ride along unchanged. It mutates in place, so a
    /// signal added later is carried too — the rebuild cannot
    /// drop it.
    pub fn with_context(mut self, context: impl Into<String>) -> Self {
        self.context = context.into();
        self
    }

    /// This instance's remediation, when one was attached.
    pub fn remediation_opt(&self) -> Option<&str> {
        self.remediation.as_deref()
    }

    /// The remediation to render: this instance's, else the kind's
    /// generic one.
    pub fn remediation(&self) -> &str {
        self.remediation
            .as_deref()
            .unwrap_or_else(|| self.kind.remediation())
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn exit_code(&self) -> i32 {
        self.kind.exit_code()
    }

    /// The JSON payload written to stdout on failure. The shape is stable:
    /// `{"error": {"code": ..., "message": ..., "remediation": ...,
    /// "context": ...}}`. `context` is omitted when empty.
    /// `remediation` is this instance's remediation when one was
    /// attached, else the kind's generic remediation — one field,
    /// never both. The structured outcome fields render only when
    /// set: `status` (the HTTP status that produced the error),
    /// `retry_after_seconds` / `retry_after_unusable` (the
    /// response's `Retry-After`), and `may_have_applied` /
    /// `creation_proven` / `definitively_not_applied` (whether
    /// the mutation landed) — an agent deciding whether to
    /// retry reads them as data instead of parsing the
    /// context string.
    pub fn to_json(&self) -> serde_json::Value {
        let mut error = serde_json::json!({
            "code": self.kind.code(),
            "message": self.kind.message(),
            "remediation": self.remediation(),
        });
        if !self.context.is_empty() {
            error["context"] = serde_json::Value::String(self.context.clone());
        }
        if let Some(status) = self.status {
            error["status"] = serde_json::json!(status);
        }
        match self.retry_after {
            RetryAfterSignal::Wait(wait) => {
                // Round up: a rendered wait shorter than the
                // server named invites retrying sooner than asked.
                let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
                error["retry_after_seconds"] = serde_json::json!(seconds);
            }
            RetryAfterSignal::Unusable => {
                error["retry_after_unusable"] = serde_json::json!(true);
            }
            RetryAfterSignal::Absent => {}
        }
        match self.mutation_signal {
            MutationSignal::MayHaveApplied => {
                error["may_have_applied"] = serde_json::json!(true);
            }
            MutationSignal::CreationProven => {
                error["creation_proven"] = serde_json::json!(true);
            }
            MutationSignal::DefinitivelyNotApplied => {
                error["definitively_not_applied"] = serde_json::json!(true);
            }
            MutationSignal::None => {}
        }
        serde_json::json!({ "error": error })
    }
}

/// `Serialize` delegates to [`GeectlError::to_json`], so the serde
/// form is the same stable shape as the JSON payload on stdout
/// (`{"error": {"code", "message", "remediation", "context", ...}}`). A
/// derived `Serialize` would instead emit `{"kind", "context"}` and
/// diverge from the contract.
impl Serialize for GeectlError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.to_json().serialize(serializer)
    }
}

impl fmt::Display for GeectlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.context.is_empty() {
            write!(f, "{}: {}", self.kind.code(), self.kind.message())
        } else {
            write!(
                f,
                "{}: {} ({})",
                self.kind.code(),
                self.kind.message(),
                self.context
            )
        }
    }
}

impl std::error::Error for GeectlError {}

/// The validator-crate seam: geectl errors handed to the crate
/// (downloader / committed-files impls) keep their kind code,
/// rendered form, and remediation; crate errors coming back
/// restore the original kind when the code names one.
impl From<GeectlError> for opensuse_source_validator::error::Error {
    fn from(err: GeectlError) -> Self {
        use opensuse_source_validator::error::ErrorKind as CrateKind;
        let kind = match err.kind {
            ErrorKind::NotFound => CrateKind::NotFound,
            ErrorKind::UndecodableContent => CrateKind::UndecodableContent,
            ErrorKind::UnsupportedContentEncoding => CrateKind::UnsupportedContentEncoding,
            ErrorKind::InvalidInput => CrateKind::InvalidInput,
            _ => CrateKind::InternalError,
        };
        let rendered = err.to_string();
        use opensuse_source_validator::error::AdapterRetryAfter;
        opensuse_source_validator::error::Error::from_adapter(
            kind,
            err.context.clone(),
            err.kind.code(),
            rendered,
            err.remediation.clone(),
            err.status,
            match err.retry_after {
                RetryAfterSignal::Absent => AdapterRetryAfter::Absent,
                RetryAfterSignal::Wait(wait) => AdapterRetryAfter::Wait(wait),
                RetryAfterSignal::Unusable => AdapterRetryAfter::Unusable,
            },
        )
    }
}

impl From<opensuse_source_validator::error::Error> for GeectlError {
    fn from(err: opensuse_source_validator::error::Error) -> Self {
        use opensuse_source_validator::error::ErrorKind as CrateKind;
        let kind = err
            .adapter_code()
            .and_then(ErrorKind::from_code)
            .unwrap_or(match err.kind() {
                CrateKind::NotFound => ErrorKind::NotFound,
                CrateKind::UndecodableContent => ErrorKind::UndecodableContent,
                CrateKind::UnsupportedContentEncoding => ErrorKind::UnsupportedContentEncoding,
                CrateKind::InvalidInput => ErrorKind::InvalidInput,
                CrateKind::InternalError => ErrorKind::InternalError,
            });
        let mut out = GeectlError::new(kind, err.context().to_string());
        if let Some(remediation) = err.adapter_remediation() {
            out.remediation = Some(remediation.to_string());
        }
        out.status = err.adapter_status();
        use opensuse_source_validator::error::AdapterRetryAfter;
        out.retry_after = match err.adapter_retry_after() {
            Some(AdapterRetryAfter::Wait(wait)) => RetryAfterSignal::Wait(wait),
            Some(AdapterRetryAfter::Unusable) => RetryAfterSignal::Unusable,
            _ => RetryAfterSignal::Absent,
        };
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutation_signals_survive_rewrap_and_render_in_json() {
        // The mutation outcome is structured data for agents: a
        // caller deciding whether to retry must not parse the
        // context string to learn the request may have applied.
        let err = GeectlError::new(ErrorKind::ServerError, "put failed").with_may_have_applied();
        assert!(err.may_have_applied());
        assert!(!err.creation_proven());
        let rewrapped = err.with_context("create package");
        assert!(rewrapped.may_have_applied());
        assert_eq!(rewrapped.to_json()["error"]["may_have_applied"], true);
        assert!(
            rewrapped.to_json()["error"]
                .get("creation_proven")
                .is_none()
        );
        let proven =
            GeectlError::new(ErrorKind::ServerError, "read back failed").with_creation_proven();
        assert!(proven.creation_proven());
        assert!(!proven.may_have_applied());
        assert_eq!(proven.to_json()["error"]["creation_proven"], true);
        assert!(proven.to_json()["error"].get("may_have_applied").is_none());
        let rewrapped_proven = proven.with_context("create repo");
        assert!(rewrapped_proven.creation_proven());
        assert!(!rewrapped_proven.may_have_applied());
        let definitive =
            GeectlError::new(ErrorKind::ServerError, "refused").with_definitively_not_applied();
        assert!(definitive.definitively_not_applied());
        assert!(!definitive.may_have_applied());
        assert!(!definitive.creation_proven());
        let rewrapped_definitive = definitive.with_context("create package");
        assert!(rewrapped_definitive.definitively_not_applied());
        assert_eq!(
            rewrapped_definitive.to_json()["error"]["definitively_not_applied"],
            true
        );
        assert!(
            rewrapped_definitive.to_json()["error"]
                .get("may_have_applied")
                .is_none()
        );
        // No signal renders none of the fields.
        let plain = GeectlError::new(ErrorKind::ServerError, "put failed");
        assert!(plain.to_json()["error"].get("may_have_applied").is_none());
        assert!(plain.to_json()["error"].get("creation_proven").is_none());
        assert!(
            plain.to_json()["error"]
                .get("definitively_not_applied")
                .is_none()
        );
    }

    #[test]
    fn ambiguous_mutation_failure_is_classified_by_status_and_kind() {
        // The shapes the real transport produces for a mutation
        // whose outcome is unknown, none of them flagged.
        for err in [
            GeectlError::new(ErrorKind::ServerError, "x").with_status(500),
            GeectlError::new(ErrorKind::ServerError, "x").with_status(503),
            GeectlError::new(ErrorKind::ServerError, "malformed ok body"),
            GeectlError::new(ErrorKind::Timeout, "x"),
            GeectlError::new(ErrorKind::Timeout, "x").with_status(408),
            GeectlError::new(ErrorKind::NetworkError, "x"),
            GeectlError::new(ErrorKind::AuthFailed, "x")
                .with_status(500)
                .with_may_have_applied(),
        ] {
            assert!(err.is_ambiguous_mutation_failure(), "{err}");
        }
        // Definitive refusals prove the mutation did not land.
        for err in [
            // A refusal document or a pre-write refusal reads
            // as a server error: the definitive stamp, not
            // the kind, is what proves nothing landed.
            GeectlError::new(ErrorKind::ServerError, "x").with_definitively_not_applied(),
            GeectlError::new(ErrorKind::ServerError, "x")
                .with_status(500)
                .with_definitively_not_applied(),
            GeectlError::new(ErrorKind::InvalidInput, "x").with_status(400),
            GeectlError::new(ErrorKind::AuthFailed, "x").with_status(401),
            GeectlError::new(ErrorKind::AuthFailed, "x").with_status(403),
            GeectlError::new(ErrorKind::NotFound, "x").with_status(404),
            GeectlError::new(ErrorKind::AlreadyExists, "x").with_status(409),
            GeectlError::new(ErrorKind::RateLimited, "x").with_status(429),
        ] {
            assert!(!err.is_ambiguous_mutation_failure(), "{err}");
        }
    }

    #[test]
    fn http_status_and_retry_after_render_in_json() {
        // Status and Retry-After are structured fields, not only
        // words in the context: an agent backs off on the number.
        let err = GeectlError::new(ErrorKind::RateLimited, "slow down")
            .with_status(429)
            .with_retry_after_signal(RetryAfterSignal::Wait(Duration::from_millis(1500)));
        let json = err.to_json();
        assert_eq!(json["error"]["status"], 429);
        // The wait rounds up: rendering a shorter wait than the
        // server named would invite retrying sooner than asked.
        assert_eq!(json["error"]["retry_after_seconds"], 2);
        assert!(json["error"].get("retry_after_unusable").is_none());
        // An unusable header renders as its own field: present but
        // unreadable is not absent, and no wait is claimed.
        let err = GeectlError::new(ErrorKind::RateLimited, "slow down")
            .with_status(429)
            .with_retry_after_signal(RetryAfterSignal::Unusable);
        let json = err.to_json();
        assert_eq!(json["error"]["retry_after_unusable"], true);
        assert!(json["error"].get("retry_after_seconds").is_none());
        // No HTTP response renders none of the fields.
        let plain = GeectlError::new(ErrorKind::InvalidInput, "bad input");
        let json = plain.to_json();
        assert!(json["error"].get("status").is_none());
        assert!(json["error"].get("retry_after_seconds").is_none());
        assert!(json["error"].get("retry_after_unusable").is_none());
    }

    #[test]
    fn mutation_signals_are_exclusive() {
        // One value only: setting the second signal clears the
        // first, in both directions, so no consumer ever sees
        // both set and has to pick a precedence.
        let err = GeectlError::new(ErrorKind::ServerError, "put failed")
            .with_may_have_applied()
            .with_creation_proven();
        assert!(err.creation_proven());
        assert!(!err.may_have_applied());
        let err = GeectlError::new(ErrorKind::ServerError, "put failed")
            .with_creation_proven()
            .with_may_have_applied();
        assert!(err.may_have_applied());
        assert!(!err.creation_proven());
        let err = GeectlError::new(ErrorKind::ServerError, "put failed")
            .with_may_have_applied()
            .with_definitively_not_applied();
        assert!(err.definitively_not_applied());
        assert!(!err.may_have_applied());
        let err = GeectlError::new(ErrorKind::ServerError, "put failed")
            .with_definitively_not_applied()
            .with_may_have_applied();
        assert!(err.may_have_applied());
        assert!(!err.definitively_not_applied());
    }

    #[test]
    fn refusal_blockers_survive_rewrap_and_stay_out_of_json() {
        let err = GeectlError::new(ErrorKind::InvalidInput, "refusing to delete x")
            .with_refusal_blockers(vec!["in Factory".to_string()]);
        assert_eq!(err.refusal_blockers().len(), 1);
        assert_eq!(err.refusal_blockers()[0], "in Factory");
        let rewrapped = err.with_context("delete guard");
        assert_eq!(rewrapped.refusal_blockers().len(), 1);
        assert_eq!(rewrapped.refusal_blockers()[0], "in Factory");
        assert!(
            rewrapped.to_json()["error"]
                .get("refusal_blockers")
                .is_none()
        );
    }

    #[test]
    fn unresolved_link_survives_rewrap_and_stays_out_of_json() {
        let err =
            GeectlError::new(ErrorKind::ServerError, "link did not resolve").with_unresolved_link();
        assert!(err.unresolved_link());
        assert!(!err.expansion_binding_mismatch());
        assert!(!err.stale_submitted_record);
        let rewrapped = err.with_context("expanded listing did not resolve");
        assert!(rewrapped.unresolved_link());
        assert!(
            rewrapped
                .to_json()
                .get("error")
                .and_then(|error| error.get("unresolved_link"))
                .is_none()
        );
        let plain = GeectlError::new(ErrorKind::ServerError, "another package");
        assert!(!plain.unresolved_link());
    }

    #[test]
    fn expansion_binding_mismatch_survives_rewrap_and_stays_out_of_json() {
        // A pinned expanded listing whose binding names another
        // revision (or none) is a permanent contradiction a
        // caller drops as stale, told from a transient server
        // error by this signal, never by the message text.
        let err = GeectlError::new(ErrorKind::ServerError, "binds to another revision")
            .with_expansion_binding_mismatch();
        assert!(err.expansion_binding_mismatch());
        assert!(!err.unresolved_link());
        assert!(!err.stale_submitted_record);
        let rewrapped = err.with_context("expanded listing did not bind");
        assert!(rewrapped.expansion_binding_mismatch());
        assert!(
            rewrapped
                .to_json()
                .get("error")
                .and_then(|error| error.get("expansion_binding_mismatch"))
                .is_none()
        );
        let plain = GeectlError::new(ErrorKind::ServerError, "server returned 500");
        assert!(!plain.expansion_binding_mismatch());
    }

    #[test]
    fn stale_submitted_record_survives_rewrap_and_stays_out_of_json() {
        // #1244 CR5: the failed-clear diagnostic rides on the
        // error as a structured signal, so the CLI tells a failed
        // recovery clear from a successful one without matching
        // the rendered message.
        let err = GeectlError::new(ErrorKind::WorkingCopyInconsistent, "write failed")
            .with_stale_submitted_record();
        assert!(err.stale_submitted_record());
        assert!(err.stale_submitted_record);
        assert!(!err.unresolved_link());
        assert!(!err.expansion_binding_mismatch());
        let rewrapped = err.with_context("record submitted request");
        assert!(rewrapped.stale_submitted_record());
        assert!(
            rewrapped.to_json()["error"]
                .get("stale_submitted_record")
                .is_none()
        );
        let mut plain = GeectlError::new(ErrorKind::WorkingCopyInconsistent, "write failed");
        assert!(!plain.stale_submitted_record());
        assert!(!plain.stale_submitted_record);
        plain.stale_submitted_record = true;
        assert!(plain.stale_submitted_record());
        assert!(!plain.unresolved_link());
        assert!(!plain.expansion_binding_mismatch());
    }

    #[test]
    fn every_kind_renders_without_panicking() {
        // The error path must work when everything else is already broken.
        for kind in ErrorKind::all() {
            let err = GeectlError::new(*kind, "test context");
            let _ = err.to_string();
            let json = err.to_json();
            assert_eq!(json["error"]["code"], kind.code());
            assert_eq!(json["error"]["message"], kind.message());
            assert_eq!(json["error"]["remediation"], kind.remediation());
            assert_eq!(json["error"]["context"], "test context");
            assert!(kind.exit_code() > 0);
        }
    }

    #[test]
    fn empty_context_is_omitted_from_json() {
        let err = GeectlError::new(ErrorKind::NotFound, "");
        let json = err.to_json();
        assert!(json["error"].get("context").is_none());
        assert_eq!(
            err.to_string(),
            "not_found: the requested resource does not exist"
        );
    }

    #[test]
    fn per_instance_remediation_replaces_the_kind_default() {
        // One authoritative hint: the instance remediation is the
        // JSON `remediation` field and the kind's generic line is
        // gone, not buried in `context` or printed alongside.
        let err = GeectlError::new(ErrorKind::InvalidInput, "refusing to forward a/b")
            .with_remediation("record the devel project first: geectl request file-change-devel");
        assert_eq!(
            err.remediation(),
            "record the devel project first: geectl request file-change-devel"
        );
        let json = err.to_json();
        assert_eq!(
            json["error"]["remediation"],
            "record the devel project first: geectl request file-change-devel"
        );
        assert!(
            !json["error"]["remediation"]
                .as_str()
                .unwrap()
                .contains("fix the input")
        );
        assert_eq!(json["error"]["context"], "refusing to forward a/b");
        assert!(!err.to_string().contains("record the devel project"));
        // Without an instance remediation the kind default stands,
        // and `with_remediation_opt(None)` keeps it.
        let bare = GeectlError::new(ErrorKind::InvalidInput, "bad name");
        assert_eq!(bare.remediation(), ErrorKind::InvalidInput.remediation());
        let kept = bare.with_remediation_opt(None);
        assert_eq!(kept.remediation(), ErrorKind::InvalidInput.remediation());
        assert!(kept.remediation_opt().is_none());
    }

    #[test]
    fn with_status_opt_carries_a_status_and_keeps_none() {
        let err = GeectlError::new(ErrorKind::AuthFailed, "forbidden").with_status_opt(Some(403));
        assert_eq!(err.status(), Some(403));
        let bare = GeectlError::new(ErrorKind::AuthFailed, "forbidden").with_status_opt(None);
        assert_eq!(bare.status(), None);
    }

    #[test]
    fn serialize_matches_to_json() {
        // The serde form must be the same shape as to_json(): a
        // derived Serialize would emit {"kind", "context"} instead.
        let err = GeectlError::new(ErrorKind::NotFound, "test context");
        let via_serde: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&err).unwrap()).unwrap();
        assert_eq!(via_serde, err.to_json());
        // And the empty-context omission holds in both forms.
        let err = GeectlError::new(ErrorKind::NotFound, "");
        let via_serde: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&err).unwrap()).unwrap();
        assert_eq!(via_serde, err.to_json());
    }

    #[test]
    fn exit_codes_are_distinct() {
        let mut codes: Vec<i32> = ErrorKind::all().iter().map(|k| k.exit_code()).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), ErrorKind::all().len());
    }

    #[test]
    fn exit_codes_reserve_the_forward_check_outcome_codes() {
        // The forward-check outcome codes 48 and 49 live outside
        // the error kinds: no error kind may exit with them, or a
        // failure would read as a forward-check verdict. The codes
        // below 48 are exhausted (17 and 29 belonged to removed
        // kinds and are never reused), so new kinds take 50 and
        // up — never 48 or 49.
        for kind in ErrorKind::all() {
            assert!(
                kind.exit_code() != 48 && kind.exit_code() != 49,
                "error kind {} exits with {}, which is a forward-check outcome code",
                kind.code(),
                kind.exit_code()
            );
        }
    }

    #[test]
    fn serde_name_matches_code_for_every_kind() {
        // The derived serde name and the stable code() are one
        // value: the serde form is what `skipped_items[].kind`
        // and any other serialized kind carries, so a new kind
        // that renames one without the other breaks the JSON
        // contract without any test noticing.
        // The count is the tripwire: `all()` is hand-maintained,
        // so a variant added to the enum but forgotten there would
        // silently escape the pin below. Bump it with the variant.
        assert_eq!(ErrorKind::all().len(), 56);
        for kind in ErrorKind::all() {
            let serialized = serde_json::to_string(kind).unwrap();
            assert_eq!(serialized, format!("\"{}\"", kind.code()));
            let round_tripped: ErrorKind = serde_json::from_str(&serialized).unwrap();
            assert_eq!(round_tripped, *kind);
        }
    }

    #[test]
    fn validator_seam_roundtrip_preserves_status_and_retry_after() {
        // An adapter error crossing into the validator crate and
        // back keeps its HTTP status and Retry-After signal: a
        // future HTTP-backed downloader error returning through
        // the seam must not lose the JSON status/retry fields.
        let err = GeectlError::new(ErrorKind::RateLimited, "slow down")
            .with_status(429)
            .with_retry_after_signal(RetryAfterSignal::Wait(Duration::from_secs(30)));
        let rendered = err.to_string();
        let crate_err = opensuse_source_validator::error::Error::from(err);
        assert_eq!(crate_err.to_string(), rendered);
        let back = GeectlError::from(crate_err);
        assert_eq!(back.kind, ErrorKind::RateLimited);
        assert_eq!(back.status, Some(429));
        assert_eq!(
            back.retry_after,
            RetryAfterSignal::Wait(Duration::from_secs(30))
        );
    }
}
