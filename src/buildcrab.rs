//! The buildcrab engine surface: typed engine selection, the pinned
//! engine identity, and the JSON request/info/verdict contract
//! (contract version 1) geectl speaks to a buildcrab binary inside
//! the build container.
//!
//! Delivery is an explicit binary, not a linked dependency: the
//! caller names a host buildcrab binary (config
//! `build.buildcrab_binary` or the hidden `--buildcrab-binary`
//! flag), geectl copies it into the build container, probes it
//! with `info`, and refuses when the reported engine version or
//! contract range does not match the pin below. A missing binary
//! fails closed before anything runs. There is no fallback to the
//! stock engine. For an unclaimed target, the caller receives the
//! engine's refusal verdict.
//!
//! Pin update path: build the binary from the pinned commit, bump
//! [`BUILDCRAB_PINNED_SHA`] and [`BUILDCRAB_PINNED_VERSION`]
//! together in one change, and let the local-build end-to-end job
//! gate the bump. The pin is a full commit SHA, never a branch or
//! a floating tag.

use std::collections::BTreeSet;
use std::path::{Component, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{ErrorKind, GeectlError};

/// The buildcrab commit the shipped pin names. The binary the
/// caller supplies is expected to be built from this commit; the
/// `info` probe proves the version, and the SHA is recorded in
/// every plan and build record so a skew is diagnosable.
pub const BUILDCRAB_PINNED_SHA: &str = "d6c2a0ea0599e0bc4127dc101ae442e89aec4f81";
/// The buildcrab version at [`BUILDCRAB_PINNED_SHA`]: the
/// `engine_version` the `info` probe and every verdict must
/// report, exactly.
pub const BUILDCRAB_PINNED_VERSION: &str = "0.1.0";
/// The request/verdict contract version geectl speaks.
pub const BUILDCRAB_CONTRACT_VERSION: u32 = 1;
/// Where the delivered binary lands inside the build container.
pub const BUILDCRAB_CONTAINER_BINARY: &str = "/usr/local/bin/buildcrab";
/// Capabilities a buildcrab build requires, by contract name. The
/// stock engine always passes `--changelog`, so a buildcrab build
/// without the changelog capability would silently produce RPMs
/// that differ from the stock build: the capability is required,
/// and the engine refuses naming it until it declares it.
pub const BUILDCRAB_REQUIRED_CAPABILITIES: &[&str] = &["changelog"];

/// Which engine runs a local build. The stock openSUSE `build`
/// script is the default; buildcrab is opt-in per invocation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BuildEngine {
    /// The stock engine: the `build` package installed in the
    /// container.
    #[default]
    Stock,
    /// The buildcrab engine: the caller-supplied pinned binary
    /// delivered into the container.
    Buildcrab,
}

impl BuildEngine {
    /// The stable name (`stock` / `buildcrab`): the CLI flag value
    /// and the serialized form.
    pub fn name(self) -> &'static str {
        match self {
            BuildEngine::Stock => "stock",
            BuildEngine::Buildcrab => "buildcrab",
        }
    }

    /// The engine a name selects, or the refusal naming the known
    /// names.
    pub fn from_name(name: &str) -> Result<Self, GeectlError> {
        match name {
            "stock" => Ok(BuildEngine::Stock),
            "buildcrab" => Ok(BuildEngine::Buildcrab),
            other => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("unknown build engine {other:?}: known engines are stock, buildcrab"),
            )),
        }
    }
}

/// The buildcrab selection's inputs: the host binary to deliver
/// into the container and the canonical distro target the request
/// names. The distro is explicit because geectl's build
/// coordinates (project, repository, arch) do not name a distro:
/// the claimed-entry check matches the distro exactly, so guessing
/// one from the project would claim support nobody proved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildcrabOptions {
    /// The host buildcrab binary, built from
    /// [`BUILDCRAB_PINNED_SHA`].
    pub binary: PathBuf,
    /// The canonical distro id (e.g. `openSUSE:Factory`).
    pub distro: String,
    /// The canonical distro release (e.g. `16.0` for
    /// `openSUSE:Leap`), when the distro carries one separately.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distro_release: Option<String>,
}

/// The pin as data, recorded in plans and build records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildcrabPin {
    /// The pinned commit ([`BUILDCRAB_PINNED_SHA`]).
    pub sha: String,
    /// The pinned version ([`BUILDCRAB_PINNED_VERSION`]).
    pub version: String,
    /// The contract version spoken
    /// ([`BUILDCRAB_CONTRACT_VERSION`]).
    pub contract_version: u32,
}

impl BuildcrabPin {
    /// The shipped pin.
    pub fn current() -> Self {
        BuildcrabPin {
            sha: BUILDCRAB_PINNED_SHA.to_string(),
            version: BUILDCRAB_PINNED_VERSION.to_string(),
            contract_version: BUILDCRAB_CONTRACT_VERSION,
        }
    }
}

/// The canonical distro/release grammar the contract carries:
/// ASCII alphanumeric segments joined by single separators
/// (`.`, `-`, `_`, `+`, and `:` in the distro only), starting and
/// ending alphanumeric. Exact string match is the claimed-entry
/// rule, so a non-canonical spelling is refused here instead of
/// reaching the engine as a different, unclaimed target.
fn validate_canonical(field: &str, value: &str, colon: bool) -> Result<(), GeectlError> {
    let valid = !value.is_empty()
        && value.split(['.', '-', '_', '+', ':']).all(|segment| {
            !segment.is_empty() && segment.chars().all(|c| c.is_ascii_alphanumeric())
        })
        && (colon || !value.contains(':'));
    if valid {
        Ok(())
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "buildcrab {field} {value:?} is not a canonical name: ASCII alphanumeric segments joined by single separators"
            ),
        ))
    }
}

/// Validate the buildcrab options: canonical distro names and a
/// binary that exists as a regular file. A missing binary fails
/// closed here, before any fetch or container work — selecting
/// buildcrab without delivering the pinned binary is a
/// configuration error, never a silent stock build.
pub fn validate_buildcrab_options(options: &BuildcrabOptions) -> Result<(), GeectlError> {
    validate_canonical("distro", &options.distro, true)?;
    if let Some(release) = &options.distro_release {
        validate_canonical("distro release", release, false)?;
    }
    let metadata = std::fs::metadata(&options.binary).map_err(|e| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "buildcrab binary {} cannot be read: {e}; build it from the pinned commit {BUILDCRAB_PINNED_SHA} and name it with build.buildcrab_binary or --buildcrab-binary",
                options.binary.display()
            ),
        )
    })?;
    if !metadata.is_file() {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "buildcrab binary {} is not a regular file",
                options.binary.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "buildcrab binary {} is not executable",
                    options.binary.display()
                ),
            ));
        }
    }
    Ok(())
}

/// One resolved dependency in the request: the name, the
/// caller-side file location (a pkg-cache path, bind-mounted into
/// the container at the same path), and the install flags the
/// buildinfo carried. Flags the backend cannot honour refuse at
/// the engine's init naming the flag; geectl passes them through
/// faithfully instead of dropping them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildcrabDependency {
    pub name: String,
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub preinstall: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub vminstall: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub runscripts: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub noinstall: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub installonly: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub sysroot: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub location: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub hdrmd5: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub origin: Option<String>,
}

/// The distro target in the request. No settings travel: the
/// buildconfig text geectl fetches has no contract field, and
/// converting it to settings is the engine's distro-config
/// parsing, not a geectl reimplementation. The request names the
/// distro only; a claimed build needs that delivery designed
/// before it can be correct, and until then the engine's
/// unclaimed refusal is the honest result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildcrabDistro {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub release: Option<String>,
}

/// The build-root layout in the request. The directories are the
/// rpm topdir shape under `.build.packages`, the directory the
/// stock engine links its output through, so the sync-out and the
/// record's RPM collection read both engines' outputs the same
/// way.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildcrabRootLayout {
    pub root: PathBuf,
    pub sources: PathBuf,
    pub build: PathBuf,
    pub other: PathBuf,
    pub rpms: PathBuf,
    pub srpms: PathBuf,
    pub home: PathBuf,
}

impl BuildcrabRootLayout {
    /// The layout under `root` (the in-container build root).
    pub fn under(root: PathBuf) -> Self {
        BuildcrabRootLayout {
            root,
            sources: PathBuf::from(".build.packages/SOURCES"),
            build: PathBuf::from(".build.packages/BUILD"),
            other: PathBuf::from("OTHER"),
            rpms: PathBuf::from(".build.packages/RPMS"),
            srpms: PathBuf::from(".build.packages/SRPMS"),
            home: PathBuf::from("home/abuild"),
        }
    }
}

/// The contract-version-1 request geectl writes for one build.
/// Only fields geectl honours are present: a field no layer
/// honours (changelog text, sccache store, preinstall image,
/// metadata) is absent, never sent to be refused or dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildcrabRequest {
    pub contract_version: u32,
    pub backend: String,
    /// The recipe file name, relative to `sources`.
    pub recipe: PathBuf,
    /// The source directory, bind-mounted at its host path.
    pub sources: PathBuf,
    pub arch: String,
    pub distro: BuildcrabDistro,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub dependencies: Vec<BuildcrabDependency>,
    pub root_layout: BuildcrabRootLayout,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub timeout_secs: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub required_capabilities: Vec<String>,
    /// `init` or `clean`.
    #[serde(
        skip_serializing_if = "is_init_preparation",
        default = "init_preparation"
    )]
    pub root_preparation: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub release: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub log_path: Option<PathBuf>,
}

fn init_preparation() -> String {
    "init".to_string()
}

fn is_init_preparation(value: &str) -> bool {
    value == "init"
}

/// The inclusive contract-version range an engine speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractRange {
    pub min: u32,
    pub max: u32,
}

impl ContractRange {
    /// Whether `version` is in the range.
    pub fn contains(&self, version: u32) -> bool {
        self.min >= 1 && self.min <= version && version <= self.max
    }

    fn validate(&self) -> Result<(), String> {
        if self.min == 0 || self.max < self.min {
            return Err("contract range must be positive with min <= max".to_string());
        }
        Ok(())
    }
}

/// One claimed entry from the info output: a format/distro/release
/// the backend's dual-run corpus proved, for the named arches and
/// execution mode. An empty claimed list means real builds refuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimedEntry {
    pub format: String,
    pub distro: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arches: Vec<String>,
    pub mode: String,
}

/// One backend from the info output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendInfo {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub execution_modes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claimed: Vec<ClaimedEntry>,
}

/// The engine discovery output (`buildcrab info <info.json>`).
/// Unknown fields are ignored; the reader validates the shape it
/// relies on and fails closed on anything else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildcrabInfo {
    pub engine_version: String,
    pub contract_range: ContractRange,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backends: Vec<BackendInfo>,
}

impl BuildcrabInfo {
    /// The backend with this id, when the engine declares it.
    pub fn backend(&self, id: &str) -> Option<&BackendInfo> {
        self.backends.iter().find(|backend| backend.id == id)
    }
}

/// One artifact in a verdict manifest: a root-relative path, the
/// backend-defined kind, and — on a complete manifest — the size
/// and SHA-256 the caller verifies against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictArtifact {
    pub kind: String,
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// The artifact manifest: the collected artifacts and whether the
/// set is complete. On failure the partial set is marked
/// incomplete.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictManifest {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<VerdictArtifact>,
    pub complete: bool,
}

/// One stage result in a verdict. The stage name is preserved
/// verbatim: an unknown stage from a newer engine is data, never
/// mapped to a default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictStage {
    pub stage: String,
    /// `succeeded`, `failed`, or `skipped`.
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// One metrics counter in a verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictCounter {
    pub name: String,
    #[serde(default)]
    pub count: u64,
    #[serde(default)]
    pub total_ms: u64,
    #[serde(default)]
    pub max_ms: u64,
}

/// The engine verdict: the authoritative build outcome. Only the
/// exact outcome `success` is a success. Unknown fields are
/// ignored and unknown stage/error-kind names are preserved
/// verbatim, so a newer engine's verdict stays readable; a
/// missing, unparsable, or schema-invalid verdict is an engine
/// failure the caller synthesizes itself (see
/// [`synthesized_failure_verdict`]), trusting no field from the
/// invalid output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildcrabVerdict {
    pub contract_version: u32,
    pub supported_contract_versions: ContractRange,
    pub engine_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// `success` or `failure`, verbatim.
    pub outcome: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unchanged: bool,
    #[serde(default = "retry_none", skip_serializing_if = "is_retry_none")]
    pub retry: String,
    /// The failing stage, or the final stage on success, verbatim.
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
    #[serde(default)]
    pub manifest: VerdictManifest,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<VerdictStage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub counters: Vec<VerdictCounter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_path: Option<PathBuf>,
}

fn retry_none() -> String {
    "none".to_string()
}

fn is_retry_none(value: &str) -> bool {
    value == "none"
}

impl BuildcrabVerdict {
    /// Whether the verdict is a success: the exact outcome
    /// `success`, nothing else.
    pub fn is_success(&self) -> bool {
        self.outcome == "success"
    }

    /// One line naming the failure: stage, error kind, and the
    /// engine's diagnostic, for the build error the caller reads.
    pub fn failure_summary(&self) -> String {
        let kind = self.error_kind.as_deref().unwrap_or("engine");
        let diagnostic = self
            .diagnostic
            .as_deref()
            .unwrap_or("the engine reported no diagnostic");
        format!(
            "buildcrab stage {} failed ({kind}): {diagnostic}",
            self.stage
        )
    }
}

/// A token field: non-empty, no whitespace or control characters.
fn validate_token(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("{field} must be a non-empty token"));
    }
    Ok(())
}

/// Parse and validate the info output. The error names the shape
/// problem; the caller treats any error as an engine failure and
/// trusts no field from the invalid output.
pub fn parse_info(text: &str) -> Result<BuildcrabInfo, String> {
    let info: BuildcrabInfo =
        serde_json::from_str(text).map_err(|e| format!("info output is not valid JSON: {e}"))?;
    validate_token("engine_version", &info.engine_version)?;
    info.contract_range.validate()?;
    let mut ids = BTreeSet::new();
    for backend in &info.backends {
        validate_token("backend id", &backend.id)?;
        if !ids.insert(backend.id.as_str()) {
            return Err(format!("info output repeats backend {:?}", backend.id));
        }
        for capability in &backend.capabilities {
            validate_token("capability", capability)?;
        }
        for claimed in &backend.claimed {
            if claimed.format != backend.id {
                return Err(format!(
                    "claimed entry format {:?} does not name backend {:?}",
                    claimed.format, backend.id
                ));
            }
            validate_canonical("distro", &claimed.distro, true).map_err(|e| e.context)?;
            if let Some(release) = &claimed.release {
                validate_canonical("distro release", release, false).map_err(|e| e.context)?;
            }
            validate_token("claimed mode", &claimed.mode)?;
        }
    }
    Ok(info)
}

/// Check the info output against the pin: the exact pinned
/// version, a contract range covering the version geectl speaks,
/// and the `rpm` backend declared. Claimed entries are not
/// checked here: the engine's verdict is the authoritative
/// refusal for an unclaimed target, and a caller-side pre-check
/// could only drift from it.
pub fn check_info_against_pin(info: &BuildcrabInfo) -> Result<(), String> {
    if info.engine_version != BUILDCRAB_PINNED_VERSION {
        return Err(format!(
            "buildcrab binary reports version {}, the pin is {BUILDCRAB_PINNED_VERSION} ({BUILDCRAB_PINNED_SHA}); deliver the pinned binary or bump the pin",
            info.engine_version
        ));
    }
    if !info.contract_range.contains(BUILDCRAB_CONTRACT_VERSION) {
        return Err(format!(
            "buildcrab binary speaks contract {}..={}, geectl speaks {BUILDCRAB_CONTRACT_VERSION}",
            info.contract_range.min, info.contract_range.max
        ));
    }
    if info.backend("rpm").is_none() {
        return Err("buildcrab binary declares no rpm backend".to_string());
    }
    Ok(())
}

/// Parse and validate a verdict. The validation mirrors the
/// contract invariants a caller relies on: a success verdict
/// carries a complete manifest and no error, a failure verdict
/// carries an error kind, a diagnostic, and an incomplete
/// manifest. Anything else is schema-invalid and the caller
/// synthesizes its own failure verdict instead.
pub fn parse_verdict(text: &str) -> Result<BuildcrabVerdict, String> {
    let verdict: BuildcrabVerdict =
        serde_json::from_str(text).map_err(|e| format!("verdict is not valid JSON: {e}"))?;
    validate_verdict(&verdict)?;
    Ok(verdict)
}

fn validate_verdict(verdict: &BuildcrabVerdict) -> Result<(), String> {
    if verdict.contract_version != BUILDCRAB_CONTRACT_VERSION {
        return Err(format!(
            "verdict contract_version {} is not the {BUILDCRAB_CONTRACT_VERSION} geectl speaks",
            verdict.contract_version
        ));
    }
    verdict.supported_contract_versions.validate()?;
    if !verdict
        .supported_contract_versions
        .contains(verdict.contract_version)
    {
        return Err("verdict supported range does not contain its contract_version".to_string());
    }
    validate_token("engine_version", &verdict.engine_version)?;
    if let Some(backend) = &verdict.backend {
        validate_token("backend", backend)?;
    }
    validate_token("stage", &verdict.stage)?;
    if let Some(kind) = &verdict.error_kind {
        validate_token("error_kind", kind)?;
    }
    // The manifest: artifact paths are root-relative and
    // component-clean, never repeated; a complete manifest names
    // at least one artifact with size and digest for each.
    let mut paths = BTreeSet::new();
    for artifact in &verdict.manifest.artifacts {
        validate_token("artifact kind", &artifact.kind)?;
        let clean = !artifact.path.as_os_str().is_empty()
            && artifact
                .path
                .components()
                .all(|component| matches!(component, Component::Normal(_)));
        if !clean {
            return Err(format!(
                "artifact path {} is not a clean relative path",
                artifact.path.display()
            ));
        }
        if !paths.insert(&artifact.path) {
            return Err(format!(
                "manifest repeats artifact path {}",
                artifact.path.display()
            ));
        }
        if let Some(sha256) = &artifact.sha256
            && (sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()))
        {
            return Err("artifact sha256 must be 64 hex characters".to_string());
        }
        if verdict.manifest.complete && (artifact.size_bytes.is_none() || artifact.sha256.is_none())
        {
            return Err(
                "a complete manifest records size and sha256 for every artifact".to_string(),
            );
        }
    }
    if verdict.manifest.complete && verdict.manifest.artifacts.is_empty() {
        return Err("a complete manifest must name at least one artifact".to_string());
    }
    // Stages: never repeated, each result internally consistent.
    let mut stage_names = BTreeSet::new();
    for stage in &verdict.stages {
        validate_token("stage", &stage.stage)?;
        if !stage_names.insert(stage.stage.as_str()) {
            return Err(format!("verdict repeats stage {:?}", stage.stage));
        }
        match stage.outcome.as_str() {
            "succeeded" => {
                if stage.message.is_some() || stage.exit_code.is_some_and(|code| code != 0) {
                    return Err(format!(
                        "succeeded stage {:?} carries a message or a nonzero exit code",
                        stage.stage
                    ));
                }
            }
            "failed" => {
                if stage.message.is_none() || stage.exit_code == Some(0) {
                    return Err(format!(
                        "failed stage {:?} carries no message or a zero exit code",
                        stage.stage
                    ));
                }
            }
            "skipped" => {
                if stage.exit_code.is_some() || stage.duration_ms != 0 {
                    return Err(format!(
                        "skipped stage {:?} carries an exit code or a duration",
                        stage.stage
                    ));
                }
            }
            other => {
                return Err(format!(
                    "stage {:?} outcome {other:?} is not succeeded, failed, or skipped",
                    stage.stage
                ));
            }
        }
    }
    let mut counter_names = BTreeSet::new();
    for counter in &verdict.counters {
        validate_token("counter name", &counter.name)?;
        if !counter_names.insert(counter.name.as_str()) {
            return Err(format!("verdict repeats counter {:?}", counter.name));
        }
        if counter.max_ms > counter.total_ms || (counter.count == 0 && counter.total_ms != 0) {
            return Err(format!(
                "counter {:?} durations are inconsistent",
                counter.name
            ));
        }
    }
    match verdict.outcome.as_str() {
        "success" => {
            if verdict.error_kind.is_some() || verdict.diagnostic.is_some() {
                return Err(
                    "success verdict must not carry an error kind or diagnostic".to_string()
                );
            }
            if verdict.stage != "artifacts" {
                return Err("success verdict final stage is artifacts".to_string());
            }
            if !verdict.manifest.complete {
                return Err("success verdict manifest must be complete".to_string());
            }
            if !is_retry_none(&verdict.retry) {
                return Err("success verdict must not carry a retry hint".to_string());
            }
            if verdict.stages.iter().any(|stage| stage.outcome == "failed") {
                return Err("success verdict must not carry a failed stage".to_string());
            }
            for required in ["init", "build", "artifacts"] {
                let succeeded = verdict
                    .stages
                    .iter()
                    .any(|stage| stage.stage == required && stage.outcome == "succeeded");
                if !succeeded {
                    return Err(
                        "success verdict stages must record init, build, and artifacts succeeded"
                            .to_string(),
                    );
                }
            }
        }
        "failure" => {
            if verdict.unchanged {
                return Err("failure verdict is never unchanged".to_string());
            }
            if verdict.error_kind.is_none() {
                return Err("failure verdict must carry an error kind".to_string());
            }
            if verdict.diagnostic.is_none() {
                return Err("failure verdict must carry a diagnostic".to_string());
            }
            if verdict.manifest.complete {
                return Err(
                    "failure verdict manifest is the partial set, marked incomplete".to_string(),
                );
            }
            if !verdict.stages.is_empty() {
                let failed: Vec<&VerdictStage> = verdict
                    .stages
                    .iter()
                    .filter(|stage| stage.outcome == "failed")
                    .collect();
                if failed.len() != 1 || failed[0].stage != verdict.stage {
                    return Err(
                        "failure verdict stages must record exactly the failed stage".to_string(),
                    );
                }
            }
        }
        other => {
            return Err(format!(
                "verdict outcome {other:?} is not success or failure"
            ));
        }
    }
    Ok(())
}

/// The failure verdict geectl synthesizes when the engine's
/// verdict is missing, unparsable, or schema-invalid: built from
/// the pin and geectl's own observation, trusting no field from
/// the invalid output.
pub fn synthesized_failure_verdict(diagnostic: String) -> BuildcrabVerdict {
    BuildcrabVerdict {
        contract_version: BUILDCRAB_CONTRACT_VERSION,
        supported_contract_versions: ContractRange {
            min: BUILDCRAB_CONTRACT_VERSION,
            max: BUILDCRAB_CONTRACT_VERSION,
        },
        engine_version: BUILDCRAB_PINNED_VERSION.to_string(),
        backend: Some("rpm".to_string()),
        outcome: "failure".to_string(),
        unchanged: false,
        retry: retry_none(),
        stage: "init".to_string(),
        error_kind: Some("engine".to_string()),
        diagnostic: Some(diagnostic),
        manifest: VerdictManifest::default(),
        stages: Vec::new(),
        counters: Vec::new(),
        log_path: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure_verdict_json() -> String {
        serde_json::json!({
            "contract_version": 1,
            "supported_contract_versions": {"min": 1, "max": 1},
            "engine_version": BUILDCRAB_PINNED_VERSION,
            "backend": "rpm",
            "outcome": "failure",
            "stage": "init",
            "error_kind": "unsupported",
            "diagnostic": "backend \"rpm\" does not claim distro \"openSUSE:Factory\"",
            "manifest": {"artifacts": [], "complete": false},
            "stages": [
                {"stage": "init", "outcome": "failed", "duration_ms": 3, "message": "refused"}
            ],
            "future_field": {"ignored": true}
        })
        .to_string()
    }

    #[test]
    fn engine_names_round_trip_and_refuse_unknown() {
        assert_eq!(BuildEngine::default(), BuildEngine::Stock);
        assert_eq!(BuildEngine::from_name("stock").unwrap(), BuildEngine::Stock);
        assert_eq!(
            BuildEngine::from_name("buildcrab").unwrap(),
            BuildEngine::Buildcrab
        );
        let err = BuildEngine::from_name("obs-build").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("stock, buildcrab"), "{}", err.context);
    }

    #[test]
    fn canonical_distro_grammar() {
        for good in ["openSUSE:Factory", "openSUSE:Leap", "SUSE:SLE-15", "Debian"] {
            validate_canonical("distro", good, true).unwrap();
        }
        for bad in [
            "",
            "openSUSE::Factory",
            "-Factory",
            "Factory-",
            "Leap 16.0",
            "a/b",
        ] {
            assert!(
                validate_canonical("distro", bad, true).is_err(),
                "{bad:?} must refuse"
            );
        }
        validate_canonical("distro release", "16.0", false).unwrap();
        validate_canonical("distro release", "SP7", false).unwrap();
        assert!(validate_canonical("distro release", "16:0", false).is_err());
    }

    #[test]
    fn missing_binary_fails_closed() {
        let options = BuildcrabOptions {
            binary: PathBuf::from("/nonexistent/buildcrab"),
            distro: "openSUSE:Factory".to_string(),
            distro_release: None,
        };
        let err = validate_buildcrab_options(&options).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains(BUILDCRAB_PINNED_SHA),
            "{}",
            err.context
        );
    }

    #[test]
    fn unclaimed_failure_verdict_parses_and_is_not_success() {
        let verdict = parse_verdict(&failure_verdict_json()).unwrap();
        assert!(!verdict.is_success());
        assert_eq!(verdict.error_kind.as_deref(), Some("unsupported"));
        assert!(
            verdict.failure_summary().contains("does not claim"),
            "{}",
            verdict.failure_summary()
        );
    }

    #[test]
    fn unknown_stage_and_error_kind_are_preserved() {
        let mut value: serde_json::Value = serde_json::from_str(&failure_verdict_json()).unwrap();
        value["stage"] = serde_json::json!("future-stage");
        value["error_kind"] = serde_json::json!("future-kind");
        value["stages"] = serde_json::json!([
            {"stage": "future-stage", "outcome": "failed", "duration_ms": 1, "message": "x"}
        ]);
        let verdict = parse_verdict(&value.to_string()).unwrap();
        assert_eq!(verdict.stage, "future-stage");
        assert_eq!(verdict.error_kind.as_deref(), Some("future-kind"));
    }

    #[test]
    fn success_verdict_requires_complete_manifest_and_stages() {
        let success = serde_json::json!({
            "contract_version": 1,
            "supported_contract_versions": {"min": 1, "max": 1},
            "engine_version": BUILDCRAB_PINNED_VERSION,
            "backend": "rpm",
            "outcome": "success",
            "stage": "artifacts",
            "manifest": {"complete": true, "artifacts": [{
                "kind": "rpm",
                "path": ".build.packages/RPMS/x86_64/foo-1.0-1.x86_64.rpm",
                "size_bytes": 42,
                "sha256": "a".repeat(64)
            }]},
            "stages": [
                {"stage": "init", "outcome": "succeeded", "duration_ms": 1},
                {"stage": "build", "outcome": "succeeded", "duration_ms": 2},
                {"stage": "artifacts", "outcome": "succeeded", "duration_ms": 1}
            ]
        });
        let verdict = parse_verdict(&success.to_string()).unwrap();
        assert!(verdict.is_success());
        // An incomplete manifest on a success verdict is invalid:
        // the caller synthesizes a failure instead of trusting it.
        let mut broken = success.clone();
        broken["manifest"]["complete"] = serde_json::json!(false);
        assert!(parse_verdict(&broken.to_string()).is_err());
        // An unknown outcome is never a success.
        let mut unknown = success;
        unknown["outcome"] = serde_json::json!("succeeded");
        assert!(parse_verdict(&unknown.to_string()).is_err());
    }

    #[test]
    fn invalid_verdicts_refuse() {
        assert!(parse_verdict("not json").is_err());
        assert!(parse_verdict("{}").is_err());
        let mut value: serde_json::Value = serde_json::from_str(&failure_verdict_json()).unwrap();
        value["contract_version"] = serde_json::json!(99);
        assert!(parse_verdict(&value.to_string()).is_err());
        let mut value: serde_json::Value = serde_json::from_str(&failure_verdict_json()).unwrap();
        value["manifest"] = serde_json::json!({"complete": true, "artifacts": []});
        assert!(parse_verdict(&value.to_string()).is_err());
    }

    #[test]
    fn info_parses_unclaimed_and_pin_check_refuses_skew() {
        let info = parse_info(
            &serde_json::json!({
                "engine_version": BUILDCRAB_PINNED_VERSION,
                "contract_range": {"min": 1, "max": 1},
                "backends": [
                    {"id": "rpm", "capabilities": [], "execution_modes": ["engine-root"], "claimed": []}
                ]
            })
            .to_string(),
        )
        .unwrap();
        check_info_against_pin(&info).unwrap();
        assert!(info.backend("rpm").unwrap().claimed.is_empty());
        let mut skewed = info.clone();
        skewed.engine_version = "9.9.9".to_string();
        let err = check_info_against_pin(&skewed).unwrap_err();
        assert!(err.contains(BUILDCRAB_PINNED_SHA), "{err}");
        let mut no_rpm = info;
        no_rpm.backends.clear();
        assert!(check_info_against_pin(&no_rpm).is_err());
    }

    #[test]
    fn synthesized_verdict_is_a_valid_failure() {
        let verdict = synthesized_failure_verdict("verdict file missing".to_string());
        assert!(!verdict.is_success());
        validate_verdict(&verdict).unwrap();
        let text = serde_json::to_string(&verdict).unwrap();
        parse_verdict(&text).unwrap();
    }

    #[test]
    fn request_serializes_the_contract_shape() {
        let request = BuildcrabRequest {
            contract_version: BUILDCRAB_CONTRACT_VERSION,
            backend: "rpm".to_string(),
            recipe: PathBuf::from("foo.spec"),
            sources: PathBuf::from("/src/foo"),
            arch: "x86_64".to_string(),
            distro: BuildcrabDistro {
                id: "openSUSE:Factory".to_string(),
                release: None,
            },
            dependencies: vec![BuildcrabDependency {
                name: "glibc".to_string(),
                preinstall: true,
                vminstall: false,
                runscripts: false,
                noinstall: false,
                installonly: false,
                sysroot: false,
                location: Some(PathBuf::from("/cache/glibc.rpm")),
                hdrmd5: None,
                origin: Some("openSUSE:Factory".to_string()),
            }],
            root_layout: BuildcrabRootLayout::under(PathBuf::from("/tmp/root/.mount")),
            timeout_secs: Some(3600),
            required_capabilities: vec!["changelog".to_string()],
            root_preparation: "init".to_string(),
            release: None,
            log_path: Some(PathBuf::from("/tmp/root/.build.log")),
        };
        let value = serde_json::to_value(&request).unwrap();
        assert_eq!(value["contract_version"], 1);
        assert_eq!(value["backend"], "rpm");
        assert_eq!(value["distro"]["id"], "openSUSE:Factory");
        assert!(value["distro"].get("release").is_none());
        assert_eq!(value["dependencies"][0]["preinstall"], true);
        assert!(value["dependencies"][0].get("vminstall").is_none());
        assert_eq!(value["root_layout"]["rpms"], ".build.packages/RPMS");
        // No unhonoured field travels.
        for field in ["changelog", "sccache_store", "preinstall_image", "metadata"] {
            assert!(value.get(field).is_none(), "{field} must not travel");
        }
    }
}
