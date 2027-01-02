//! The buildcrab engine surface: typed engine selection, the pinned
//! engine identity, and the JSON request/info/verdict contract
//! (contract version 1) geectl speaks to a buildcrab binary inside
//! the build container.
//!
//! Buildcrab is the default and only local-build engine, linked
//! as a normal crate dependency (`buildcrab-backends`, rpm
//! and deb features). On a Linux host of the target arch geectl
//! delivers its own executable into the build container and
//! self-executes the linked engine through its hidden token;
//! a host that cannot do that (macOS, cross-arch) delivers a
//! caller-supplied pinned binary instead (config
//! `build.buildcrab_binary` or `--buildcrab-binary`, the
//! archive path). Either copy is probed with `info` and
//! refused when the reported engine version or contract range
//! does not match the expected version for its delivery kind.
//! For an unclaimed target, the caller receives the engine's
//! refusal verdict; the claim scope is tracked in #1466.

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Component, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{ErrorKind, GeectlError};

/// The buildcrab commit the shipped pin names. The
/// binary the caller supplies is
/// expected to be built from this commit; the `info` probe
/// proves the version, and the SHA is recorded in every plan
/// and build record so a skew is diagnosable.
pub const BUILDCRAB_PINNED_SHA: &str = "fd7a1a647e3a927a26416878a502815a4a74df13";
/// The buildcrab version at [`BUILDCRAB_PINNED_SHA`]: the
/// `engine_version` the `info` probe and every verdict must
/// report, exactly.
pub const BUILDCRAB_PINNED_VERSION: &str = "0.1.2";
/// The engine version linked into this geectl binary: a
/// self-exec delivery reports exactly this, never the pin.
pub const BUILDCRAB_LINKED_VERSION: &str = buildcrab_backends::ENGINE_VERSION;
/// Hidden token routing a delivered geectl copy into the
/// linked engine dispatch.
pub const BUILDCRAB_SELF_EXEC_TOKEN: &str = buildcrab_backends::dispatch::SELF_EXEC_TOKEN;
/// The request/verdict contract version geectl speaks.
pub const BUILDCRAB_CONTRACT_VERSION: u32 = 1;
/// Where the delivered binary lands inside the build container.
pub const BUILDCRAB_CONTAINER_BINARY: &str = "/usr/local/bin/buildcrab";
/// Capabilities a buildcrab build requires, by contract name. A
/// local build without the changelog capability would silently
/// produce RPMs that differ from a server build: the capability
/// is required, and the engine refuses naming it until it
/// declares it.
pub const BUILDCRAB_REQUIRED_CAPABILITIES: &[&str] = &["changelog"];

/// Which engine runs a local build: buildcrab, the default and
/// only engine. The single variant keeps the serialized
/// `engine` field in plans and build records typed; selecting
/// any other engine by name refuses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BuildEngine {
    /// The buildcrab engine, linked into geectl: delivered
    /// into the container by self-exec on Linux matching-arch
    /// hosts, as a caller-supplied pinned binary elsewhere.
    #[default]
    Buildcrab,
}

impl BuildEngine {
    /// The stable name (`buildcrab`): the CLI flag value and the
    /// serialized form.
    pub fn name(self) -> &'static str {
        match self {
            BuildEngine::Buildcrab => "buildcrab",
        }
    }

    /// The engine a name selects, or the refusal naming the only
    /// engine.
    pub fn from_name(name: &str) -> Result<Self, GeectlError> {
        match name {
            "buildcrab" => Ok(BuildEngine::Buildcrab),
            other => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "build engine {other:?} is not available: buildcrab is the only local-build engine"
                ),
            )),
        }
    }
}

/// The buildcrab selection's inputs: the optional supplied
/// binary to deliver into the container and the canonical
/// distro target the request names. The distro resolves flag
/// over config over the project name's own proof
/// (`openSUSE:Factory`, `openSUSE:Leap:<release>`; see
/// [`derive_distro`]): a project that proves no distro leaves
/// it empty and the validator refuses naming the flag and
/// config keys, because the claimed-entry check matches the
/// distro exactly and guessing one would claim support nobody
/// proved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildcrabOptions {
    /// The caller-supplied buildcrab binary, built from
    /// [`BUILDCRAB_PINNED_SHA`]: the archive delivery for
    /// hosts that cannot self-execute. `None` self-executes
    /// the linked engine on Linux matching-arch hosts and
    /// refuses by name elsewhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<PathBuf>,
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
        && value.len() <= 128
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

/// Validate the buildcrab options: canonical distro names and,
/// when a binary is supplied, a regular executable file. A
/// supplied binary that cannot run fails closed here, before
/// any fetch or container work.
pub fn validate_buildcrab_options(options: &BuildcrabOptions) -> Result<(), GeectlError> {
    validate_canonical("distro", &options.distro, true)?;
    if let Some(release) = &options.distro_release {
        validate_canonical("distro release", release, false)?;
    }
    let Some(binary) = &options.binary else {
        return Ok(());
    };
    validate_buildcrab_binary(binary)
}

/// Validate a supplied buildcrab binary on its own: a regular
/// executable file. The shell needs no distro target, so it
/// validates the binary without the build options around it.
pub fn validate_buildcrab_binary(binary: &PathBuf) -> Result<(), GeectlError> {
    let metadata = std::fs::metadata(binary).map_err(|e| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "buildcrab binary {} cannot be read: {e}; build it from the pinned commit {BUILDCRAB_PINNED_SHA} and name it with build.buildcrab_binary or --buildcrab-binary",
                binary.display()
            ),
        )
    })?;
    if !metadata.is_file() {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "buildcrab binary {} is not a regular file",
                binary.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!("buildcrab binary {} is not executable", binary.display()),
            ));
        }
    }
    Ok(())
}

/// How the engine binary reaches the build container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EngineDeliveryKind {
    /// This geectl executable, self-executing the linked
    /// engine through [`BUILDCRAB_SELF_EXEC_TOKEN`].
    SelfExec,
    /// A caller-supplied pinned buildcrab binary.
    Supplied,
}

/// The resolved engine delivery for one build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineDelivery {
    SelfExec { exe: PathBuf },
    Supplied { binary: PathBuf },
}

impl EngineDelivery {
    pub fn kind(&self) -> EngineDeliveryKind {
        match self {
            EngineDelivery::SelfExec { .. } => EngineDeliveryKind::SelfExec,
            EngineDelivery::Supplied { .. } => EngineDeliveryKind::Supplied,
        }
    }

    /// The host path copied into the container.
    pub fn path(&self) -> &PathBuf {
        match self {
            EngineDelivery::SelfExec { exe } => exe,
            EngineDelivery::Supplied { binary } => binary,
        }
    }

    /// The `engine_version` the delivered copy must report:
    /// the linked version for self-exec, the pin for a
    /// supplied archive binary.
    pub fn expected_version(&self) -> &'static str {
        match self {
            EngineDelivery::SelfExec { .. } => BUILDCRAB_LINKED_VERSION,
            EngineDelivery::Supplied { .. } => BUILDCRAB_PINNED_VERSION,
        }
    }

    /// In-container argv prefix for the engine surface:
    /// the delivered binary, plus the self-exec token when
    /// the copy is geectl itself.
    pub fn container_argv_prefix(&self) -> Vec<String> {
        match self {
            EngineDelivery::SelfExec { .. } => vec![
                BUILDCRAB_CONTAINER_BINARY.to_string(),
                BUILDCRAB_SELF_EXEC_TOKEN.to_string(),
            ],
            EngineDelivery::Supplied { .. } => {
                vec![BUILDCRAB_CONTAINER_BINARY.to_string()]
            }
        }
    }
}

/// Resolve the engine delivery for a host/target pair. A
/// supplied binary is the archive path and wins on any host
/// of the target arch. Without one, only a Linux host of the
/// target arch can self-execute; every other shape refuses
/// by name.
pub fn select_engine_delivery(
    host_os: &str,
    host_arch: &str,
    target_arch: &str,
    supplied: Option<PathBuf>,
    current_exe: Option<PathBuf>,
) -> Result<EngineDelivery, GeectlError> {
    if host_arch != target_arch {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "buildcrab delivery for {target_arch} on a {host_arch} host cannot run in the build container; build on a {target_arch} host"
            ),
        ));
    }
    if let Some(binary) = supplied {
        return Ok(EngineDelivery::Supplied { binary });
    }
    if host_os != "linux" {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "buildcrab self-exec needs a Linux host, this host is {host_os}: supply the pinned archive binary with --buildcrab-binary or build.buildcrab_binary"
            ),
        ));
    }
    match current_exe {
        Some(exe) => Ok(EngineDelivery::SelfExec { exe }),
        None => Err(GeectlError::new(
            ErrorKind::ConfigError,
            "buildcrab self-exec cannot name the current executable; supply the pinned archive binary with --buildcrab-binary or build.buildcrab_binary",
        )),
    }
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

/// The distro target in the request: the distro identity and
/// the buildconfig settings converted from the `_buildconfig`
/// geectl fetched (macros, optflags, release, buildflags), via
/// the conversion API in `buildcrab-backends` — the same code
/// the engine's own OBS surface applies, linked rather than
/// reimplemented. A buildconfig the conversion refuses fails
/// the build before the engine runs, naming the directive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildcrabDistro {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub release: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    pub settings: BTreeMap<String, Vec<String>>,
}

/// The build metadata geectl can state faithfully: the package
/// being built and the host architecture. Incarnation,
/// disturl, buildtime, and vcs are scheduler facts a local
/// build does not have; they stay absent, never invented.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildcrabMetadata {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub host_arch: Option<String>,
}

impl BuildcrabMetadata {
    fn is_empty(&self) -> bool {
        self.package.is_none() && self.host_arch.is_none()
    }
}

/// The distro target a project name alone proves, when it
/// proves one: `openSUSE:Factory` is the Factory distro with
/// no release, `openSUSE:Leap:<release>` is Leap at that
/// release. Any other project (a home or devel project, a
/// branch) proves nothing about its target distro, so the
/// caller names it with `--buildcrab-distro` or the config
/// instead of geectl guessing a wrong package.
pub fn derive_distro(project: &str) -> Option<(String, Option<String>)> {
    if project == "openSUSE:Factory" {
        return Some(("openSUSE:Factory".to_string(), None));
    }
    if let Some(release) = project.strip_prefix("openSUSE:Leap:")
        && !release.is_empty()
        && !release.contains(':')
    {
        return Some(("openSUSE:Leap".to_string(), Some(release.to_string())));
    }
    None
}

/// The build-root layout in the request. The directories are the
/// rpm topdir shape under `.build.packages`, so the sync-out and
/// the record's RPM collection read the engine's output the same
/// way as the preserved root layout.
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
/// honours yet (sccache store, preinstall image) is absent,
/// never sent to be refused or dropped, and the flag that
/// would need it refuses by name instead.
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
    /// The multibuild flavor, as the contract variant.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub variant: Option<String>,
    /// The parallel job count, when the caller named one;
    /// absent leaves the backend default.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub jobs: Option<NonZeroU32>,
    /// The converted `.changes` changelog text, stamped with
    /// `source_date_epoch` from the same conversion.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub changelog: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub source_date_epoch: Option<u64>,
    /// Caller macro defines, `name value` per entry.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub defines: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub with_features: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub without_features: Vec<String>,
    /// Whether `%check` runs, when the caller named it;
    /// absent leaves the backend default.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub checks: Option<bool>,
    #[serde(skip_serializing_if = "BuildcrabMetadata::is_empty", default)]
    pub metadata: BuildcrabMetadata,
}

fn init_preparation() -> String {
    "init".to_string()
}

fn is_init_preparation(value: &str) -> bool {
    value == "init"
}

/// The contract shell request: command fragments run through
/// the preserved root's `/bin/sh` as the build user. Fragments
/// join with `&&` engine-side and travel on the shell's stdin,
/// never in argv. There is no interactive shell: the fragment
/// list is never empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildcrabShellRequest {
    pub contract_version: u32,
    pub root_layout: BuildcrabRootLayout,
    pub commands: Vec<String>,
    pub timeout_secs: NonZeroU64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
}

/// The engine shell result. Exactly one shape holds: `ran`
/// carries one of exit code, signal, or `timed_out` with the
/// captured output and no diagnostic; `refused` carries the
/// error kind and diagnostic and no exit or output. A shell
/// exit code is data under `ran`, never an engine failure.
/// Unknown fields are ignored; anything schema-invalid is
/// refused by the reader, trusting no field from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildcrabShellResult {
    pub contract_version: u32,
    pub supported_contract_versions: ContractRange,
    pub engine_version: String,
    /// `ran` or `refused`, verbatim.
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timed_out: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stdout: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stderr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

impl BuildcrabShellResult {
    /// Whether the shell ran: the exact outcome `ran`.
    pub fn ran(&self) -> bool {
        self.outcome == "ran"
    }

    /// One line naming the refusal, for the error the caller
    /// reads.
    pub fn refusal_summary(&self) -> String {
        let kind = self.error_kind.as_deref().unwrap_or("engine");
        let diagnostic = self
            .diagnostic
            .as_deref()
            .unwrap_or("the engine reported no diagnostic");
        format!("buildcrab shell refused ({kind}): {diagnostic}")
    }
}

/// Parse and validate a shell result against the delivery's
/// expected engine version.
pub fn parse_shell_result_expected(
    text: &str,
    expected_version: &str,
) -> Result<BuildcrabShellResult, String> {
    let result: BuildcrabShellResult =
        serde_json::from_str(text).map_err(|e| format!("shell result is not valid JSON: {e}"))?;
    if result.contract_version != BUILDCRAB_CONTRACT_VERSION {
        return Err(format!(
            "shell result contract_version {} is not the {BUILDCRAB_CONTRACT_VERSION} geectl speaks",
            result.contract_version
        ));
    }
    result.supported_contract_versions.validate()?;
    if !result
        .supported_contract_versions
        .contains(result.contract_version)
    {
        return Err("shell result supported range does not contain its contract_version".into());
    }
    validate_token("engine_version", &result.engine_version)?;
    if result.engine_version != expected_version {
        return Err(format!(
            "shell result engine_version {} is not the expected {expected_version}",
            result.engine_version
        ));
    }
    if let Some(kind) = &result.error_kind {
        validate_token("error_kind", kind)?;
    }
    if let Some(diagnostic) = &result.diagnostic {
        validate_multiline("diagnostic", diagnostic)?;
    }
    match result.outcome.as_str() {
        "ran" => {
            if result.error_kind.is_some() || result.diagnostic.is_some() {
                return Err("a ran shell result carries a refusal diagnostic".into());
            }
            let endings = usize::from(result.exit_code.is_some())
                + usize::from(result.signal.is_some())
                + usize::from(result.timed_out);
            if endings != 1 {
                return Err(
                    "a ran shell result carries not exactly one of exit_code, signal, timed_out"
                        .into(),
                );
            }
            if result.signal.is_some_and(|signal| signal <= 0) {
                return Err("shell result signal must be positive".into());
            }
        }
        "refused" => {
            if result.error_kind.is_none() || result.diagnostic.is_none() {
                return Err("a refused shell result names no error kind or diagnostic".into());
            }
            if result.exit_code.is_some()
                || result.signal.is_some()
                || result.timed_out
                || !result.stdout.is_empty()
                || !result.stderr.is_empty()
            {
                return Err("a refused shell result carries an exit or output".into());
            }
        }
        other => {
            return Err(format!(
                "shell result outcome {other:?} is not ran or refused"
            ));
        }
    }
    Ok(result)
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
    /// The backend that produced the verdict. A success verdict
    /// names the requested `rpm` backend; only a failure verdict
    /// may name none (a stable refusal that precedes backend
    /// dispatch), and no other backend is accepted.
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

/// Clean single-line text: non-empty once trimmed, no leading or
/// trailing whitespace, no control characters other than tab.
fn validate_text(field: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty()
        || value != value.trim()
        || value.chars().any(|c| c.is_control() && c != '\t')
    {
        return Err(format!(
            "{field} must be non-empty text without control characters"
        ));
    }
    Ok(())
}

/// A character a diagnostic must never carry: a control
/// character other than tab and newline. The validator refuses
/// it in an engine diagnostic and the synthesized-verdict
/// constructor sanitizes it out of geectl's own, so both sides
/// of the boundary share the one predicate.
fn is_diagnostic_control(c: char) -> bool {
    c.is_control() && !matches!(c, '\t' | '\n')
}

/// Multiline text (the diagnostic): non-empty once trimmed, no
/// control characters other than tab and newline — a diagnostic
/// carrying a terminal escape is contract-invalid, never relayed.
fn validate_multiline(field: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() || value.chars().any(is_diagnostic_control) {
        return Err(format!(
            "{field} must be non-empty text without control characters"
        ));
    }
    Ok(())
}

/// The execution modes the contract declares: a closed enum, so
/// an unknown mode in info output is a skewed engine, not data to
/// preserve.
const EXECUTION_MODES: [&str; 3] = ["engine-root", "provider-owns-root", "declaration-less"];

/// The known stages in execution order.
const KNOWN_STAGES: [&str; 5] = ["init", "install", "scriptlet", "build", "artifacts"];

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
        let mut capabilities = BTreeSet::new();
        for capability in &backend.capabilities {
            validate_token("capability", capability)?;
            if !capabilities.insert(capability.as_str()) {
                return Err(format!(
                    "info output repeats capability {capability:?} for backend {:?}",
                    backend.id
                ));
            }
        }
        if backend.execution_modes.is_empty() {
            return Err(format!(
                "backend {:?} declares no execution mode",
                backend.id
            ));
        }
        let mut modes = BTreeSet::new();
        for mode in &backend.execution_modes {
            validate_token("execution mode", mode)?;
            if !EXECUTION_MODES.contains(&mode.as_str()) {
                return Err(format!(
                    "backend {:?} declares unknown execution mode {mode:?}",
                    backend.id
                ));
            }
            if !modes.insert(mode.as_str()) {
                return Err(format!(
                    "info output repeats execution mode {mode:?} for backend {:?}",
                    backend.id
                ));
            }
        }
        let mut claimed_entries = BTreeSet::new();
        for claimed in &backend.claimed {
            validate_token("claimed format", &claimed.format)?;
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
            if !modes.contains(claimed.mode.as_str()) {
                return Err(format!(
                    "claimed entry mode {:?} is not a declared execution mode of backend {:?}",
                    claimed.mode, backend.id
                ));
            }
            let mut arches = BTreeSet::new();
            for arch in &claimed.arches {
                validate_token("claimed arch", arch)?;
                if !arches.insert(arch.as_str()) {
                    return Err(format!(
                        "claimed entry repeats arch {arch:?} for backend {:?}",
                        backend.id
                    ));
                }
            }
            let key = (
                claimed.format.as_str(),
                claimed.distro.as_str(),
                claimed.release.as_deref(),
                claimed.arches.clone(),
                claimed.mode.as_str(),
            );
            if !claimed_entries.insert(key) {
                return Err(format!(
                    "info output repeats a claimed entry for backend {:?}",
                    backend.id
                ));
            }
        }
    }
    Ok(info)
}

/// Check the info output against the pin: the exact pinned
/// version, a contract range covering the version geectl speaks,
/// and the `rpm` and `deb` backends declared. Claimed entries
/// are not checked here: the engine's verdict is the
/// authoritative refusal for an unclaimed target, and a
/// caller-side pre-check could only drift from it.
pub fn check_info_against_pin(info: &BuildcrabInfo) -> Result<(), String> {
    check_info_against_expected(info, BUILDCRAB_PINNED_VERSION)
}

/// Check the info output against the delivery's expected
/// engine version, a contract range covering the version
/// geectl speaks, and the `rpm` and `deb` backends declared.
pub fn check_info_against_expected(
    info: &BuildcrabInfo,
    expected_version: &str,
) -> Result<(), String> {
    if info.engine_version != expected_version {
        return Err(format!(
            "buildcrab binary reports version {}, expected {expected_version}; deliver the matching binary or bump the pin",
            info.engine_version
        ));
    }
    if !info.contract_range.contains(BUILDCRAB_CONTRACT_VERSION) {
        return Err(format!(
            "buildcrab binary speaks contract {}..={}, geectl speaks {BUILDCRAB_CONTRACT_VERSION}",
            info.contract_range.min, info.contract_range.max
        ));
    }
    for backend in ["rpm", "deb"] {
        if info.backend(backend).is_none() {
            return Err(format!("buildcrab binary declares no {backend} backend"));
        }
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
    parse_verdict_expected(text, BUILDCRAB_PINNED_VERSION)
}

/// Parse and validate a verdict against the delivery's
/// expected engine version.
pub fn parse_verdict_expected(
    text: &str,
    expected_version: &str,
) -> Result<BuildcrabVerdict, String> {
    let verdict: BuildcrabVerdict =
        serde_json::from_str(text).map_err(|e| format!("verdict is not valid JSON: {e}"))?;
    validate_verdict(&verdict, expected_version)?;
    Ok(verdict)
}

fn validate_verdict(verdict: &BuildcrabVerdict, expected_version: &str) -> Result<(), String> {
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
    // The verdict identity is bound to the pin and the request:
    // the exact pinned engine version, and the rpm backend the
    // request named. A stable refusal can precede backend
    // dispatch, so a failure verdict may name no backend; a
    // success verdict must name rpm, and a verdict naming
    // another backend is not this build's verdict.
    validate_token("engine_version", &verdict.engine_version)?;
    if verdict.engine_version != expected_version {
        return Err(format!(
            "verdict engine_version {} is not the expected {expected_version}",
            verdict.engine_version
        ));
    }
    match verdict.backend.as_deref() {
        Some("rpm") => {}
        None if verdict.outcome == "failure" => {}
        other => {
            return Err(format!(
                "verdict backend {other:?} is not the \"rpm\" backend geectl requested: only a failure verdict may name no backend"
            ));
        }
    }
    validate_token("stage", &verdict.stage)?;
    if let Some(kind) = &verdict.error_kind {
        validate_token("error_kind", kind)?;
    }
    if !matches!(
        verdict.retry.as_str(),
        "none" | "retry" | "retry-other-host"
    ) {
        return Err(format!(
            "verdict retry {:?} is not none, retry, or retry-other-host",
            verdict.retry
        ));
    }
    if let Some(diagnostic) = &verdict.diagnostic {
        validate_multiline("diagnostic", diagnostic)?;
    }
    if let Some(log_path) = &verdict.log_path {
        let clean = !log_path.as_os_str().is_empty()
            && log_path
                .to_str()
                .is_some_and(|text| !text.chars().any(|c| c.is_control()));
        if !clean {
            return Err("verdict log_path must be a clean path".to_string());
        }
    }
    // The manifest: artifact paths are root-relative and
    // component-clean, never repeated; a complete manifest names
    // at least one artifact with size and digest for each.
    let mut paths = BTreeSet::new();
    for artifact in &verdict.manifest.artifacts {
        validate_token("artifact kind", &artifact.kind)?;
        let clean = !artifact.path.as_os_str().is_empty()
            && artifact.path.to_str().is_some_and(|text| {
                !text.chars().any(|c| c.is_control())
                    && !text
                        .split(std::path::is_separator)
                        .any(|segment| segment == ".")
            })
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
        if let Some(message) = &stage.message {
            validate_text("stage message", message)?;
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
                if stage.message.is_none() {
                    return Err(format!(
                        "skipped stage {:?} carries no skip reason",
                        stage.stage
                    ));
                }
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
    let known_order: Vec<usize> = verdict
        .stages
        .iter()
        .filter_map(|stage| KNOWN_STAGES.iter().position(|known| *known == stage.stage))
        .collect();
    if known_order.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("verdict known stages must be in execution order".to_string());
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
            if !is_retry_none(&verdict.retry)
                && !matches!(verdict.error_kind.as_deref(), Some("engine" | "caller"))
            {
                return Err("only engine and caller failures carry a retry hint".to_string());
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
                if let Some(failed_index) = KNOWN_STAGES
                    .iter()
                    .position(|known| *known == verdict.stage)
                {
                    for stage in &verdict.stages {
                        if let Some(index) =
                            KNOWN_STAGES.iter().position(|known| *known == stage.stage)
                            && index > failed_index
                            && stage.outcome != "skipped"
                        {
                            return Err("stages after the failed stage must be skipped".to_string());
                        }
                    }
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

/// Reconcile a complete manifest against the artifacts that
/// actually arrived: every manifest entry matches one collected
/// file by name, size, and SHA-256, and no collected file is left
/// unclaimed. The sync-out flattens RPMs into the host root, so
/// the match is by file name and digest, never by the manifest's
/// root-relative directory. A success verdict whose manifest does
/// not reconcile is not green: the caller records the build
/// failed instead of trusting the verdict alone.
pub fn verify_manifest(manifest: &VerdictManifest, collected: &[PathBuf]) -> Result<(), String> {
    use sha2::Digest;
    if !manifest.complete {
        return Err("manifest is incomplete".to_string());
    }
    // The collected set as (name, size, sha256) triples, read once.
    let mut delivered: Vec<(std::ffi::OsString, u64, String)> = Vec::new();
    for path in collected {
        let name = path
            .file_name()
            .ok_or_else(|| format!("collected artifact {} has no file name", path.display()))?
            .to_os_string();
        let mut file = std::fs::File::open(path)
            .map_err(|e| format!("cannot read collected artifact {}: {e}", path.display()))?;
        let mut hasher = sha2::Sha256::new();
        let mut size = 0u64;
        let mut buffer = [0u8; 8192];
        loop {
            let read = std::io::Read::read(&mut file, &mut buffer)
                .map_err(|e| format!("cannot read collected artifact {}: {e}", path.display()))?;
            if read == 0 {
                break;
            }
            size += read as u64;
            hasher.update(&buffer[..read]);
        }
        let digest = hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        delivered.push((name, size, digest));
    }
    for artifact in &manifest.artifacts {
        let (Some(size), Some(sha256)) = (artifact.size_bytes, artifact.sha256.as_deref()) else {
            return Err(format!(
                "manifest artifact {} records no size and sha256",
                artifact.path.display()
            ));
        };
        let name = artifact.path.file_name().ok_or_else(|| {
            format!(
                "manifest artifact {} has no file name",
                artifact.path.display()
            )
        })?;
        let Some(index) =
            delivered
                .iter()
                .position(|(delivered_name, delivered_size, delivered_sha)| {
                    delivered_name == name
                        && *delivered_size == size
                        && delivered_sha.eq_ignore_ascii_case(sha256)
                })
        else {
            return Err(format!(
                "manifest artifact {} (size {size}, sha256 {sha256}) did not arrive as recorded",
                artifact.path.display()
            ));
        };
        delivered.remove(index);
    }
    if let Some((name, _, _)) = delivered.first() {
        return Err(format!(
            "collected artifact {} is not in the manifest",
            PathBuf::from(name).display()
        ));
    }
    Ok(())
}

/// A diagnostic geectl can record and reparse: control
/// characters (terminal escapes, NULs — the observation can
/// carry whatever the invalid output or the filesystem carried)
/// become the replacement character, carriage returns become
/// newlines, and a diagnostic with nothing readable left
/// names that instead.
/// Sanitizing here, at construction, keeps every synthesized
/// verdict inside the same contract the reader enforces.
fn sanitize_diagnostic(diagnostic: String) -> String {
    let clean: String = diagnostic
        .chars()
        .map(|c| {
            if c == '\r' {
                '\n'
            } else if is_diagnostic_control(c) {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect();
    if clean.trim().is_empty() {
        "the engine reported no usable diagnostic".to_string()
    } else {
        clean
    }
}

/// The failure verdict geectl synthesizes when the engine's
/// verdict is missing, unparsable, or schema-invalid, or when
/// geectl's own observation contradicts a success verdict (the
/// manifest reconciliation, the engine exit code): built from
/// the pin and geectl's own observation, trusting no field from
/// the invalid output. The diagnostic is sanitized so the
/// verdict reparses as itself.
pub fn synthesized_failure_verdict(diagnostic: String) -> BuildcrabVerdict {
    synthesized_failure_verdict_expected(diagnostic, BUILDCRAB_PINNED_VERSION)
}

/// The synthesized failure verdict naming the delivery's
/// expected engine version.
pub fn synthesized_failure_verdict_expected(
    diagnostic: String,
    expected_version: &str,
) -> BuildcrabVerdict {
    BuildcrabVerdict {
        contract_version: BUILDCRAB_CONTRACT_VERSION,
        supported_contract_versions: ContractRange {
            min: BUILDCRAB_CONTRACT_VERSION,
            max: BUILDCRAB_CONTRACT_VERSION,
        },
        engine_version: expected_version.to_string(),
        backend: Some("rpm".to_string()),
        outcome: "failure".to_string(),
        unchanged: false,
        retry: retry_none(),
        stage: "init".to_string(),
        error_kind: Some("engine".to_string()),
        diagnostic: Some(sanitize_diagnostic(diagnostic)),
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
        // Buildcrab is the default and only local-build engine:
        // A non-buildcrab engine name refuses by name.
        assert_eq!(BuildEngine::default(), BuildEngine::Buildcrab);
        assert_eq!(
            BuildEngine::from_name("buildcrab").unwrap(),
            BuildEngine::Buildcrab
        );
        let err = BuildEngine::from_name("stock").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("stock") && err.context.contains("buildcrab is the only"),
            "{}",
            err.context
        );
        let err = BuildEngine::from_name("obs-build").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("buildcrab is the only"),
            "{}",
            err.context
        );
    }

    #[test]
    fn distro_derivation_only_proves_factory_and_leap() {
        assert_eq!(
            derive_distro("openSUSE:Factory"),
            Some(("openSUSE:Factory".to_string(), None))
        );
        assert_eq!(
            derive_distro("openSUSE:Leap:16.0"),
            Some(("openSUSE:Leap".to_string(), Some("16.0".to_string())))
        );
        assert_eq!(derive_distro("home:scarabeus_iv"), None);
        assert_eq!(derive_distro("devel:tools"), None);
        assert_eq!(derive_distro("openSUSE:Leap:"), None);
        assert_eq!(derive_distro("openSUSE:Leap:16.0:Update"), None);
    }

    #[test]
    fn delivery_linux_matching_arch_self_execs_current_exe() {
        let exe = PathBuf::from("/usr/bin/geectl");
        let delivery =
            select_engine_delivery("linux", "x86_64", "x86_64", None, Some(exe.clone())).unwrap();
        assert_eq!(delivery, EngineDelivery::SelfExec { exe });
        assert_eq!(delivery.kind(), EngineDeliveryKind::SelfExec);
        assert_eq!(delivery.expected_version(), BUILDCRAB_LINKED_VERSION);
        assert_eq!(
            delivery.container_argv_prefix(),
            vec![
                BUILDCRAB_CONTAINER_BINARY.to_string(),
                BUILDCRAB_SELF_EXEC_TOKEN.to_string(),
            ]
        );
    }

    #[test]
    fn delivery_macos_without_supplied_binary_refuses_named() {
        // A macOS geectl binary is Mach-O: it cannot run in the
        // Linux build container, so self-exec is not an option
        // and no archive is fetched implicitly. The refusal
        // names the supplied-binary path.
        let err = select_engine_delivery(
            "macos",
            "aarch64",
            "aarch64",
            None,
            Some(PathBuf::from("/opt/homebrew/bin/geectl")),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("macos"), "{}", err.context);
        assert!(
            err.context.contains("--buildcrab-binary"),
            "{}",
            err.context
        );
    }

    #[test]
    fn delivery_supplied_binary_is_the_archive_path_on_any_host() {
        // The explicit binary (the archive path macOS and
        // cross-arch hosts use) wins even on Linux, and it is
        // probed against the pin, not the linked version.
        for os in ["linux", "macos"] {
            let binary = PathBuf::from("/opt/buildcrab/buildcrab");
            let delivery = select_engine_delivery(
                os,
                "aarch64",
                "aarch64",
                Some(binary.clone()),
                Some(PathBuf::from("/usr/bin/geectl")),
            )
            .unwrap();
            assert_eq!(delivery, EngineDelivery::Supplied { binary });
            assert_eq!(delivery.kind(), EngineDeliveryKind::Supplied);
            assert_eq!(delivery.expected_version(), BUILDCRAB_PINNED_VERSION);
            assert_eq!(
                delivery.container_argv_prefix(),
                vec![BUILDCRAB_CONTAINER_BINARY.to_string()]
            );
        }
    }

    #[test]
    fn delivery_arch_mismatch_refuses_named() {
        // Cross-arch with no supplied binary: the current
        // executable cannot run as the target-arch engine.
        let err = select_engine_delivery(
            "linux",
            "x86_64",
            "aarch64",
            None,
            Some(PathBuf::from("/usr/bin/geectl")),
        )
        .unwrap_err();
        assert!(err.context.contains("x86_64"), "{}", err.context);
        assert!(err.context.contains("aarch64"), "{}", err.context);
        // A supplied binary does not rescue an arch mismatch
        // either: the container arch is the target arch.
        let err = select_engine_delivery(
            "linux",
            "x86_64",
            "aarch64",
            Some(PathBuf::from("/opt/buildcrab/buildcrab")),
            Some(PathBuf::from("/usr/bin/geectl")),
        )
        .unwrap_err();
        assert!(err.context.contains("aarch64"), "{}", err.context);
    }

    #[test]
    fn delivery_linux_without_current_exe_refuses_named() {
        let err = select_engine_delivery("linux", "x86_64", "x86_64", None, None).unwrap_err();
        assert!(
            err.context.contains("current executable"),
            "{}",
            err.context
        );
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
            binary: Some(PathBuf::from("/nonexistent/buildcrab")),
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
                    {"id": "rpm", "capabilities": [], "execution_modes": ["engine-root"], "claimed": []},
                    {"id": "deb", "capabilities": [], "execution_modes": ["engine-root"], "claimed": []}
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
        assert!(err.contains(BUILDCRAB_PINNED_VERSION), "{err}");
        let mut no_rpm = info;
        no_rpm.backends.clear();
        assert!(check_info_against_pin(&no_rpm).is_err());
    }

    #[test]
    fn linked_dispatch_declares_the_deb_backend() {
        // The deb feature is linked into the self-exec
        // dispatch: the info document the delivered copy
        // reports declares the deb backend with claimed
        // tuples, and a deb request routes to that backend
        // instead of refusing as unknown.
        let dir = tempfile::tempdir().unwrap();
        let info_path = dir.path().join("info.json");
        let code = buildcrab_backends::dispatch::run_embedder_dispatch_os(
            std::ffi::OsStr::new("geectl"),
            &[
                std::ffi::OsString::from(BUILDCRAB_SELF_EXEC_TOKEN),
                std::ffi::OsString::from("info"),
                info_path.clone().into_os_string(),
            ],
        );
        assert_eq!(code, Some(0));
        let info = parse_info(&std::fs::read_to_string(&info_path).unwrap()).unwrap();
        let deb = info.backend("deb").expect("deb backend declared");
        assert!(!deb.claimed.is_empty(), "deb claimed tuples declared");
        check_info_against_expected(&info, BUILDCRAB_LINKED_VERSION).unwrap();

        let sources = dir.path().join("sources");
        std::fs::create_dir_all(sources.join("debian")).unwrap();
        std::fs::write(
            sources.join("debian/control"),
            "Source: demo\nMaintainer: Demo <demo@example.invalid>\n\nPackage: demo\nArchitecture: any\nDescription: demo\n",
        )
        .unwrap();
        let request = serde_json::json!({
            "contract_version": 1,
            "backend": "deb",
            "recipe": "debian/control",
            "sources": sources,
            "arch": "x86_64",
            "distro": {"id": "debian"},
            "root_layout": {"root": dir.path().join("root")},
        });
        let request_path = dir.path().join("request.json");
        std::fs::write(&request_path, request.to_string()).unwrap();
        let verdict_path = dir.path().join("verdict.json");
        let code = buildcrab_backends::dispatch::run_embedder_dispatch_os(
            std::ffi::OsStr::new("geectl"),
            &[
                std::ffi::OsString::from(BUILDCRAB_SELF_EXEC_TOKEN),
                std::ffi::OsString::from("run"),
                request_path.into_os_string(),
                verdict_path.clone().into_os_string(),
            ],
        );
        assert_eq!(code, Some(1));
        let verdict: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&verdict_path).unwrap()).unwrap();
        let text = verdict.to_string();
        assert!(
            !text.contains("unknown backend"),
            "deb request did not route to the deb backend: {text}"
        );
        assert_eq!(verdict["backend"], "deb", "{text}");
    }

    #[test]
    fn verdict_identity_is_bound_to_the_pin_and_the_request() {
        // A verdict from another engine version is not the pinned
        // engine's verdict, however well-formed.
        let mut value: serde_json::Value = serde_json::from_str(&failure_verdict_json()).unwrap();
        value["engine_version"] = serde_json::json!("9.9.9");
        assert!(parse_verdict(&value.to_string()).is_err());
        // The request names backend rpm. A stable refusal can
        // precede backend dispatch, so a failure verdict naming
        // no backend is still this build's refusal; a success
        // verdict must name rpm, and a verdict naming another
        // backend is never this build's verdict.
        let mut value: serde_json::Value = serde_json::from_str(&failure_verdict_json()).unwrap();
        value.as_object_mut().unwrap().remove("backend");
        let verdict = parse_verdict(&value.to_string()).unwrap();
        assert!(!verdict.is_success());
        assert_eq!(verdict.backend, None);
        let mut value: serde_json::Value = serde_json::from_str(&failure_verdict_json()).unwrap();
        value["backend"] = serde_json::json!("deb");
        assert!(parse_verdict(&value.to_string()).is_err());
        let success = |backend: Option<&str>| {
            let mut value = serde_json::json!({
                "contract_version": 1,
                "supported_contract_versions": {"min": 1, "max": 1},
                "engine_version": BUILDCRAB_PINNED_VERSION,
                "outcome": "success",
                "stage": "artifacts",
                "manifest": {"complete": true, "artifacts": [{
                    "kind": "rpm",
                    "path": "RPMS/foo-1.0-1.x86_64.rpm",
                    "size_bytes": 42,
                    "sha256": "a".repeat(64)
                }]},
                "stages": [
                    {"stage": "init", "outcome": "succeeded", "duration_ms": 1},
                    {"stage": "build", "outcome": "succeeded", "duration_ms": 2},
                    {"stage": "artifacts", "outcome": "succeeded", "duration_ms": 1}
                ]
            });
            if let Some(backend) = backend {
                value["backend"] = serde_json::json!(backend);
            }
            value.to_string()
        };
        assert!(parse_verdict(&success(Some("rpm"))).unwrap().is_success());
        assert!(parse_verdict(&success(None)).is_err());
        assert!(parse_verdict(&success(Some("deb"))).is_err());
    }

    #[test]
    fn contract_invalid_verdict_shapes_refuse() {
        let base: serde_json::Value = serde_json::from_str(&failure_verdict_json()).unwrap();
        let mut cases: Vec<serde_json::Value> = Vec::new();
        // Control characters in the diagnostic (terminal escape).
        let mut v = base.clone();
        v["diagnostic"] = serde_json::json!("refused \u{1b}[31mred");
        cases.push(v);
        // An empty diagnostic names nothing.
        let mut v = base.clone();
        v["diagnostic"] = serde_json::json!("   ");
        cases.push(v);
        // Retry is a closed enum.
        let mut v = base.clone();
        v["retry"] = serde_json::json!("sometimes");
        cases.push(v);
        // A retry hint rides only engine/caller failures.
        let mut v = base.clone();
        v["retry"] = serde_json::json!("retry");
        cases.push(v);
        // A skipped stage carries its skip reason.
        let mut v = base.clone();
        v["stages"] = serde_json::json!([
            {"stage": "init", "outcome": "failed", "duration_ms": 1, "message": "refused"},
            {"stage": "build", "outcome": "skipped"}
        ]);
        cases.push(v);
        // A stage message is clean text: no control characters,
        // no leading whitespace, never empty.
        for message in [" refused", "refused\u{7}", ""] {
            let mut v = base.clone();
            v["stages"][0]["message"] = serde_json::json!(message);
            cases.push(v);
        }
        // Known stages run in execution order.
        let mut v = base.clone();
        v["stage"] = serde_json::json!("build");
        v["stages"] = serde_json::json!([
            {"stage": "build", "outcome": "failed", "duration_ms": 1, "message": "boom"},
            {"stage": "init", "outcome": "succeeded", "duration_ms": 1}
        ]);
        cases.push(v);
        // Stages after the failed stage are skipped, never run.
        let mut v = base.clone();
        v["stages"] = serde_json::json!([
            {"stage": "init", "outcome": "failed", "duration_ms": 1, "message": "refused"},
            {"stage": "build", "outcome": "succeeded", "duration_ms": 1}
        ]);
        cases.push(v);
        // An artifact path carries no control characters and no
        // current-directory segment.
        for path in ["RPMS/a\nb.rpm", "RPMS/./a.rpm", "./a.rpm"] {
            let mut v = base.clone();
            v["manifest"] = serde_json::json!({"complete": false, "artifacts": [
                {"kind": "rpm", "path": path}
            ]});
            cases.push(v);
        }
        // The log path carries no control characters.
        let mut v = base.clone();
        v["log_path"] = serde_json::json!("/tmp/a\u{1b}b.log");
        cases.push(v);
        for case in cases {
            assert!(
                parse_verdict(&case.to_string()).is_err(),
                "must refuse: {case}"
            );
        }
        // The valid shapes still parse: a retry hint on an engine
        // failure, a skipped stage with its reason.
        let mut v = base.clone();
        v["error_kind"] = serde_json::json!("engine");
        v["retry"] = serde_json::json!("retry-other-host");
        v["stages"] = serde_json::json!([
            {"stage": "init", "outcome": "failed", "duration_ms": 1, "message": "refused"},
            {"stage": "build", "outcome": "skipped", "message": "init failed"}
        ]);
        parse_verdict(&v.to_string()).unwrap();
    }

    #[test]
    fn contract_invalid_info_shapes_refuse() {
        let base = serde_json::json!({
            "engine_version": BUILDCRAB_PINNED_VERSION,
            "contract_range": {"min": 1, "max": 1},
            "backends": [{
                "id": "rpm",
                "capabilities": ["changelog"],
                "execution_modes": ["engine-root"],
                "claimed": [{
                    "format": "rpm",
                    "distro": "openSUSE:Factory",
                    "arches": ["x86_64"],
                    "mode": "engine-root"
                }]
            }]
        });
        parse_info(&base.to_string()).unwrap();
        let mut cases: Vec<serde_json::Value> = Vec::new();
        // Duplicate capability.
        let mut v = base.clone();
        v["backends"][0]["capabilities"] = serde_json::json!(["changelog", "changelog"]);
        cases.push(v);
        // Duplicate, unknown, and empty execution modes.
        for modes in [
            serde_json::json!(["engine-root", "engine-root"]),
            serde_json::json!(["warp-drive"]),
            serde_json::json!([]),
            serde_json::json!(["engine root"]),
        ] {
            let mut v = base.clone();
            v["backends"][0]["execution_modes"] = modes;
            cases.push(v);
        }
        // Claimed arches are tokens, never repeated.
        for arches in [
            serde_json::json!(["x86_64", "x86_64"]),
            serde_json::json!(["x86 64"]),
            serde_json::json!([""]),
        ] {
            let mut v = base.clone();
            v["backends"][0]["claimed"][0]["arches"] = arches;
            cases.push(v);
        }
        // A claimed mode is a declared execution mode.
        for mode in ["provider-owns-root", "warp-drive"] {
            let mut v = base.clone();
            v["backends"][0]["claimed"][0]["mode"] = serde_json::json!(mode);
            cases.push(v);
        }
        // Claimed entries never repeat.
        let mut v = base.clone();
        let entry = v["backends"][0]["claimed"][0].clone();
        v["backends"][0]["claimed"] = serde_json::json!([entry.clone(), entry]);
        cases.push(v);
        for case in cases {
            assert!(
                parse_info(&case.to_string()).is_err(),
                "must refuse: {case}"
            );
        }
    }

    #[test]
    fn synthesized_verdict_is_a_valid_failure() {
        // The diagnostic is geectl's own observation and can
        // carry whatever the invalid output or the filesystem
        // carried: terminal escapes, carriage returns, NULs, or
        // nothing readable at all. The synthesized verdict is
        // written to the host verdict file and the record, so it
        // must sanitize at construction and reparse as itself.
        for diagnostic in [
            "verdict file missing",
            "refused \u{1b}[31mred\r\nnext\u{0}line",
            "   ",
            "\u{1b}\u{7}",
            "",
        ] {
            let verdict = synthesized_failure_verdict(diagnostic.to_string());
            assert!(!verdict.is_success(), "{diagnostic:?}");
            validate_verdict(&verdict, BUILDCRAB_PINNED_VERSION).unwrap();
            let text = serde_json::to_string(&verdict).unwrap();
            assert_eq!(parse_verdict(&text).unwrap(), verdict, "{diagnostic:?}");
            let clean = verdict.diagnostic.as_deref().unwrap();
            assert!(!clean.trim().is_empty(), "{diagnostic:?}");
            assert!(
                clean
                    .chars()
                    .all(|c| !c.is_control() || matches!(c, '\t' | '\n')),
                "{diagnostic:?}: {clean:?}"
            );
        }
        let verdict = synthesized_failure_verdict("refused \u{1b}[31mred".to_string());
        let clean = verdict.diagnostic.as_deref().unwrap();
        assert!(clean.contains("refused"), "{clean:?}");
        assert!(clean.contains("[31mred"), "{clean:?}");
    }

    #[test]
    fn manifest_reconciles_against_delivered_artifacts() {
        // sha256("fake"), the delivered artifact's digest.
        let digest = "b5d54c39e66671c9731b9f471e585d8262cd4f54963f0c93082d8dcf334d4c78";
        let dir =
            crate::env::temp_dir().join(format!("geectl-manifest-verify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rpm = dir.join("foo-1.0-1.x86_64.rpm");
        std::fs::write(&rpm, b"fake").unwrap();
        let manifest = |sha256: &str, size: u64| VerdictManifest {
            complete: true,
            artifacts: vec![VerdictArtifact {
                kind: "rpm".to_string(),
                path: PathBuf::from(".build.packages/RPMS/x86_64/foo-1.0-1.x86_64.rpm"),
                size_bytes: Some(size),
                sha256: Some(sha256.to_string()),
            }],
        };
        verify_manifest(&manifest(digest, 4), std::slice::from_ref(&rpm)).unwrap();
        // Uppercase hex is the same digest.
        verify_manifest(
            &manifest(&digest.to_uppercase(), 4),
            std::slice::from_ref(&rpm),
        )
        .unwrap();
        // A digest or size that does not match the delivered file,
        // a missing artifact, and an unclaimed collected file all
        // refuse: green requires the reconciliation.
        assert!(
            verify_manifest(&manifest(&"a".repeat(64), 4), std::slice::from_ref(&rpm)).is_err()
        );
        assert!(verify_manifest(&manifest(digest, 5), std::slice::from_ref(&rpm)).is_err());
        assert!(verify_manifest(&manifest(digest, 4), &[]).is_err());
        let extra = dir.join("bar-1.0-1.x86_64.rpm");
        std::fs::write(&extra, b"fake").unwrap();
        assert!(verify_manifest(&manifest(digest, 4), &[rpm.clone(), extra]).is_err());
        let incomplete = VerdictManifest {
            complete: false,
            ..manifest(digest, 4)
        };
        assert!(verify_manifest(&incomplete, &[rpm]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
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
                settings: BTreeMap::from([(
                    "macros".to_string(),
                    vec!["%vendor openSUSE".to_string()],
                )]),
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
            variant: Some("test".to_string()),
            jobs: NonZeroU32::new(4),
            changelog: Some("* Wed May 27 2026 Jane <jane@example.com>\n- Update\n".to_string()),
            source_date_epoch: Some(1_779_000_000),
            defines: vec!["demo 1".to_string()],
            with_features: vec!["ssl".to_string()],
            without_features: vec!["doc".to_string()],
            checks: Some(false),
            metadata: BuildcrabMetadata {
                package: Some("foo".to_string()),
                host_arch: Some("x86_64".to_string()),
            },
        };
        let value = serde_json::to_value(&request).unwrap();
        assert_eq!(value["contract_version"], 1);
        assert_eq!(value["backend"], "rpm");
        assert_eq!(value["distro"]["id"], "openSUSE:Factory");
        assert!(value["distro"].get("release").is_none());
        assert_eq!(value["dependencies"][0]["preinstall"], true);
        assert!(value["dependencies"][0].get("vminstall").is_none());
        assert_eq!(value["root_layout"]["rpms"], ".build.packages/RPMS");
        // The converted request fields travel.
        assert_eq!(value["distro"]["settings"]["macros"][0], "%vendor openSUSE");
        assert_eq!(value["variant"], "test");
        assert_eq!(value["jobs"], 4);
        assert!(value["changelog"].as_str().unwrap().contains("- Update"));
        assert_eq!(value["source_date_epoch"], 1_779_000_000);
        assert_eq!(value["defines"][0], "demo 1");
        assert_eq!(value["with_features"][0], "ssl");
        assert_eq!(value["without_features"][0], "doc");
        assert_eq!(value["checks"], false);
        assert_eq!(value["metadata"]["package"], "foo");
        assert_eq!(value["metadata"]["host_arch"], "x86_64");
        // No unhonoured field travels.
        for field in ["sccache_store", "preinstall_image"] {
            assert!(value.get(field).is_none(), "{field} must not travel");
        }
    }
}
