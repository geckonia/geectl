//! geectl — Geeko Controller, a CLI for openSUSE packaging. The
//! library is the core; the binary is a thin CLI over it, so tools
//! (freshcrab) link the same logic instead of shelling out.
//!
//! - [`error`] error store; [`url`] URL builder, one encoder per
//!   context; [`changelog`] `.changes` rules; [`http`] bounded
//!   client; [`config`] XDG config, never credentials.
//! - [`auth`] credentials (OBS Signature, Basic fallback, Gitea
//!   Bearer/SSH), session cookie, persisted 401 breaker. CLI layer
//!   internal; [`run_cli`] entry, [`cli_command`] feeds
//!   `geectl-gen`. [`debug`]/[`metrics`] stream and counters.
//! - [`obs`] OBS operations, dry-run default;
//!   [`pull_request`] uniform SR/PR surface; [`xml`] editor;
//!   [`text`] mixed-encoding decoding; [`staging`] git-obs staging;
//!   [`gitea`] git-backed operations.
//! - [`local_build`]/[`buildcrab`] podman build vertical;
//!   [`version`]/[`capability`] EVR grammar; [`working_copy`] git
//!   checkout/update/commit/pull; [`periodic`] daily prune.
//!
//! # Public-surface bounds
//!
//! Public enums are exhaustive, except spec-model enums
//! (`#[non_exhaustive]` via re-export). Auth breaker and raw oscrc
//! are internal; `oscrc::read_oscrc_sections` never returns a
//! password; `auth::load_dotenv` is the one secret-bearing return.
//!
//! ```
//! use geectl::{error::GeectlError, url::UrlBuilder};
//! fn main() -> Result<(), GeectlError> {
//!     let url = UrlBuilder::new("https://api.opensuse.org")?
//!         .segment("source").segment("devel:tools")
//!         .segment("geectl").query("view", "info+meta").build();
//!     let expected = concat!("https://api.opensuse.org/source/",
//!         "devel:tools/geectl?view=info%2Bmeta");
//!     assert_eq!(url, expected);
//!     assert!(UrlBuilder::new("http://api.opensuse.org").is_err());
//!     Ok(())
//! }
//! ```

pub mod auth;
pub(crate) mod auth_breaker;
pub mod backend;
pub mod bounded_get;
pub mod branch_marker;
pub mod buildcrab;
/// The capability grammar lives in `opensuse-spec-model`
/// (re-exported by the validator crate); re-exported so
/// `geectl::capability` paths compile beside
/// `geectl::version`.
pub mod capability {
    pub use opensuse_source_validator::capability::{
        Capability, CapabilityOp, DependencyTag, MacroCapability, NamespaceKind, RichDependency,
        split_dependency_list,
    };
}
pub mod changelog;
pub mod checkout_record;
// Beta clippy large_unopt_stack_frames fires on the clap derive
// parser frames in the modules allowed below; the allow sits on
// the module because the lint fires in the derive-generated impl,
// where an enum-level allow does not reach.
#[allow(unknown_lints, clippy::large_unopt_stack_frames)]
pub(crate) mod cli;
pub(crate) mod cli_arms;
pub(crate) mod cli_branch;
pub(crate) mod cli_dispatch;
// Derive parser frame; see the note above pub(crate) mod cli.
#[allow(unknown_lints, clippy::large_unopt_stack_frames)]
pub(crate) mod cli_build;
pub(crate) mod cli_changelog;
pub(crate) mod cli_check;
// Derive parser frame; see the note above pub(crate) mod cli.
#[allow(unknown_lints, clippy::large_unopt_stack_frames)]
pub(crate) mod cli_gitea;
// Derive parser frame; see the note above pub(crate) mod cli.
#[allow(unknown_lints, clippy::large_unopt_stack_frames)]
pub(crate) mod cli_local_build;
pub(crate) mod cli_maintenance;
pub(crate) mod cli_meta;
pub(crate) mod cli_person;
pub(crate) mod cli_prjconf;
pub(crate) mod cli_ptf;
pub(crate) mod cli_pull_request;
// Derive parser frame; see the note above pub(crate) mod cli.
#[allow(unknown_lints, clippy::large_unopt_stack_frames)]
pub(crate) mod cli_remote;
// Derive parser frame; see the note above pub(crate) mod cli.
#[allow(unknown_lints, clippy::large_unopt_stack_frames)]
pub(crate) mod cli_request;
pub(crate) mod cli_service;
pub(crate) mod cli_working_copy;
pub mod config;
pub mod debug;
pub mod download;
pub(crate) mod env;
pub mod error;
pub mod gitea;
pub(crate) mod gitea_name;
pub mod http;
pub(crate) mod http_recording;
pub mod import_srcpkg;
pub mod leap_maintenance;
pub mod local_build;
pub mod maintainership;
pub mod membership;
pub mod meta;
pub mod metrics;
pub mod obs;
pub mod obs_name;
// Derive parser frame; see the note above pub(crate) mod cli.
#[allow(unknown_lints, clippy::large_unopt_stack_frames)]
pub(crate) mod osc_shim;
pub mod oscrc;
pub(crate) mod output;
pub mod path_encoding;
pub mod periodic;
pub mod person;
pub mod ptf;
pub mod pull_request;
pub mod pull_request_handle;
pub(crate) mod remote_url;
pub mod rpm;
pub(crate) mod session_cookie;
pub(crate) mod signature_auth;
/// The spec model lives in `opensuse-spec-model` (re-exported
/// by the validator crate);
/// re-exported so `geectl::spec` paths compile unchanged,
/// stable classification / document / value helpers included.
/// The scanner seam helpers stay crate-internal.
pub mod spec {
    pub use opensuse_source_validator::document;
    pub use opensuse_source_validator::spec::{
        ConditionalKind, ConditionalOpener, DefineOptions, DirectiveLine, MacroDefinition,
        NumberedTagDefinition, ParserDirectiveKind, SectionKind, SpecDependency, SpecInfo,
        TARBALL_SUFFIXES, TagLine, TagNumber, conditional_branch, conditional_opener,
        expand_source_value, extract_spec_version, glob_match, has_unresolved_macro,
        is_conditional_directive, is_parser_directive, is_spec_section_directive,
        numbered_tag_definition, parse_directive_line, parse_macro_definition,
        parse_macro_definition_argument, parse_macro_undefinition, parse_spec, parse_tag_line,
        resolves_via_obscpio, skip_define_options, source_value_matches,
        source_value_matches_expanded, spec_section_name, spec_tag,
    };
}
pub mod staging;
pub mod url;
/// The validator registry lives in `opensuse-source-validator`;
/// re-exported so `geectl::validators` paths compile unchanged,
/// with the geectl-error form of the mechanism finding kept here.
/// The remaining doc-hidden seam items stay crate-internal.
pub mod validators {
    #[doc(hidden)]
    pub(crate) use opensuse_source_validator::changelog::validate::MAX_VALIDATOR_FILE_BYTES;
    /// The error type the validator seams return, nameable
    /// through `geectl` alone.
    pub use opensuse_source_validator::error::{AdapterRetryAfter, Error, ErrorKind};
    pub use opensuse_source_validator::validators::{
        BaselibsValidator, ByteContentValidator, ChangelogInputs, ChangelogValidator,
        CommittedFiles, CopyrightHolderValidator, DirCommitted, EffectivePackage, EvrDowngrade,
        EvrDowngradeJudgement, Finding, ForbiddenFilesPathsValidator, ListingCommitted,
        NameTargetValidator, PatchesAppliedValidator, RustServiceValidator,
        SUBMISSION_SERVICE_MODES, ServiceJudgement, ServiceListingKind, ServiceModeValidator,
        ServicePolicy, ServiceUrlOutcome, Severity, SourceFilesValidator, SourceUrlValidator,
        SourceValidator, SpecIdentity, SpecShapeValidator, StaleChangesValidator, TargetKind,
        UrlDownloader, ValidationCtx, ValidationPurpose, ValidatorRegistry, ValidatorReport,
        VersionDowngradeValidator, generated_service_entry, has_pending_url_downloads,
        is_byte_judged_file, judge_evr_downgrade, judge_service_listing, partition_findings,
        signed_file_name, target_kind_for,
    };
    #[doc(hidden)]
    pub(crate) use opensuse_source_validator::validators::{
        SourceEntry, UrlSourceReport, UrlSourceStatus, check_url_sources, invalid_filename,
        signed_payload_names, source_entry_matches,
    };

    /// The byte-file read limit for one remote validator view:
    /// past this many byte-judged files the view refuses before
    /// reading any of them. A package root carries patches in
    /// the tens, occasionally the low hundreds; 512 is far past
    /// any real package and small enough to bound the work.
    /// One limit for the filing view and the pull-request tree
    /// view, so the two remote views bound the same set alike.
    pub(crate) const MAX_REMOTE_BYTE_FILES: usize = 512;

    /// The total retained-bytes budget for one remote validator
    /// view: the combined raw bytes of the byte files it
    /// retains, capped at the validator bound one file may
    /// reach (`MAX_VALIDATOR_FILE_BYTES`) — the retained byte
    /// set never exceeds what one judged file may hold, and a
    /// view whose byte files together pass it refuses instead
    /// of accumulating. One budget for the filing view and the
    /// pull-request tree view.
    pub(crate) const MAX_REMOTE_BYTE_BYTES: usize = MAX_VALIDATOR_FILE_BYTES;

    /// A retained-bytes budget for one remote validator view:
    /// the combined bytes (and, where bounded, the file count)
    /// of one file class the view retains — decoded spec/changes
    /// text, or raw byte files. A single file is already capped
    /// by the per-file bound, but the combined retained bytes
    /// are not — a package with many files could otherwise
    /// retain far more than the validation can handle.
    pub(crate) struct RetainedByteBudget {
        files: usize,
        total: usize,
        max_files: usize,
        max_bytes: usize,
    }

    impl RetainedByteBudget {
        pub(crate) fn new(max_files: usize, max_bytes: usize) -> Self {
            Self {
                files: 0,
                total: 0,
                max_files,
                max_bytes,
            }
        }

        /// The bytes still retainable under the budget.
        pub(crate) fn remaining_bytes(&self) -> usize {
            self.max_bytes.saturating_sub(self.total)
        }

        /// The files still retainable under the budget.
        pub(crate) fn remaining_files(&self) -> usize {
            self.max_files.saturating_sub(self.files)
        }

        /// Charge one file's bytes against the budget, before
        /// the caller retains them: past the budget the read
        /// refuses instead of accumulating.
        pub(crate) fn charge(
            &mut self,
            name: &str,
            bytes: usize,
        ) -> Result<(), crate::error::GeectlError> {
            if self.files >= self.max_files {
                return Err(crate::error::GeectlError::new(
                    crate::error::ErrorKind::ServerError,
                    format!(
                        "refusing to validate: retaining {name:?} would push the retained files past the {}-file budget ({} files already retained)",
                        self.max_files, self.files
                    ),
                ));
            }
            if self.total.saturating_add(bytes) > self.max_bytes {
                return Err(crate::error::GeectlError::new(
                    crate::error::ErrorKind::ServerError,
                    format!(
                        "refusing to validate: retaining {name:?} ({bytes} bytes) would push the retained bytes past the {}-byte budget ({} bytes already retained)",
                        self.max_bytes, self.total
                    ),
                ));
            }
            self.files += 1;
            self.total += bytes;
            Ok(())
        }

        /// The budget refusal for one file, however it was
        /// caught: at read time by a remaining-budget cap, or
        /// at charge time by the retained length.
        pub(crate) fn refusal(&self, name: &str) -> crate::error::GeectlError {
            crate::error::GeectlError::new(
                crate::error::ErrorKind::ServerError,
                format!(
                    "refusing to validate: retaining {name:?} would push the retained bytes past the {}-byte budget ({} bytes already retained)",
                    self.max_bytes, self.total
                ),
            )
        }

        /// Charge one file's bytes when they fit, for a file
        /// only signature verification reads: a signed payload
        /// that does not fit the remaining budget is omitted —
        /// verification reports it skipped — instead of refusing
        /// a view whose judged files all fit, the same omission
        /// the local byte load makes for a payload it cannot
        /// read under the bound. Returns whether the charge
        /// landed.
        pub(crate) fn try_charge(&mut self, bytes: usize) -> bool {
            if self.files >= self.max_files || self.total.saturating_add(bytes) > self.max_bytes {
                return false;
            }
            self.files += 1;
            self.total += bytes;
            true
        }
    }
    #[cfg(test)]
    #[doc(hidden)]
    pub(crate) use opensuse_source_validator::validators::{
        resolves_via_obscpio_for_name, split_url_rename,
    };

    /// The source-url mechanism finding for a geectl error: one
    /// constructor so the validator and the filing
    /// construction-failure path keep the rule ID and message
    /// consistent.
    pub fn source_url_mechanism_finding(err: &crate::error::GeectlError) -> Finding {
        opensuse_source_validator::validators::source_url_mechanism_finding(
            &opensuse_source_validator::error::Error::from(err.clone()),
        )
    }
}
/// The version ordering lives in `opensuse-spec-model`
/// (re-exported by the validator crate);
/// re-exported so `geectl::version` paths compile unchanged. The
/// doc-hidden seam helpers stay crate-internal.
pub mod version {
    #[doc(hidden)]
    pub(crate) use opensuse_source_validator::version::VersionKey;
    pub use opensuse_source_validator::version::{
        Evr, compare_evr, compare_versions, is_prerelease, is_version_token,
        normalize_version_token,
    };
}
pub mod working_copy;

pub(crate) mod git_ops;
pub(crate) mod git_runner;
pub(crate) mod gitea_tree;
pub(crate) mod plan;
pub(crate) mod table;
#[cfg(test)]
mod test_scan;
pub(crate) mod text;
pub(crate) mod xml;

/// Run the shipped binary: parse the process arguments, dispatch
/// one command (or the osc shim, when argv[0] names `osc`), print
/// the result payload or the structured error, and return the
/// process exit code. The CLI definition and dispatch are
/// internal to the crate; this entry and [`cli_command`] are
/// the whole binary-facing surface, so the clap derive tree
/// never freezes into the library API a downstream consumer
/// links. [`cli_command`] is the one deliberate exception: it
/// returns a `clap::Command` for the asset generator.
pub fn run_cli() -> std::process::ExitCode {
    cli_dispatch::real_main()
}

/// The clap `Command` tree the shipped binary parses, for the
/// `geectl-gen` man-page and completion generator: the same tree
/// [`run_cli`] parses, so the generated assets can never drift
/// from the CLI. This is the one deliberate clap-typed entry in
/// the public API: a downstream linker of it couples to the
/// clap major version, unlike the derive tree, which stays
/// crate-internal.
pub fn cli_command() -> clap::Command {
    cli::cli_command()
}
