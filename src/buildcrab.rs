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
//! a host that cannot do that (macOS, cross-arch) delivers
//! the pinned release binary instead: acquired from the
//! pinned release into the build cache with its checksum
//! verified against the pin in this file, or a
//! caller-supplied copy of the same pin (config
//! `build.buildcrab_binary` or `--buildcrab-binary`).
//! Either copy is probed with `info` and
//! refused when the reported engine version or contract range
//! does not match the expected version for its delivery kind.
//! Claimed entries in the info output are the engine's
//! dual-run parity record, never an execution gate: a target
//! with no claimed entry still runs, and only semantics the
//! engine does not model refuse, by name in the verdict. A
//! claimed entry is added only with dual-run parity evidence
//! for that tuple; the scope is tracked in #1466.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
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
    /// hosts, as the pinned release binary elsewhere.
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
/// config keys, because the request names the distro exactly
/// and guessing one would build against the wrong target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildcrabOptions {
    /// The caller-supplied buildcrab binary, built from
    /// [`BUILDCRAB_PINNED_SHA`]. `None` self-executes the
    /// linked engine on Linux matching-arch hosts and
    /// acquires the pinned release binary elsewhere.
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
/// ending alphanumeric. The engine matches the distro by exact
/// string, so a non-canonical spelling is refused here instead
/// of reaching the engine as a different target.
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
    /// The pinned release binary, acquired into the build
    /// cache with its checksum verified against the pin.
    Acquired,
}

/// The resolved engine delivery for one build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineDelivery {
    SelfExec { exe: PathBuf },
    Supplied { binary: PathBuf },
    Acquired { binary: PathBuf },
}

impl EngineDelivery {
    pub fn kind(&self) -> EngineDeliveryKind {
        match self {
            EngineDelivery::SelfExec { .. } => EngineDeliveryKind::SelfExec,
            EngineDelivery::Supplied { .. } => EngineDeliveryKind::Supplied,
            EngineDelivery::Acquired { .. } => EngineDeliveryKind::Acquired,
        }
    }

    /// The host path copied into the container.
    pub fn path(&self) -> &PathBuf {
        match self {
            EngineDelivery::SelfExec { exe } => exe,
            EngineDelivery::Supplied { binary } => binary,
            EngineDelivery::Acquired { binary } => binary,
        }
    }

    /// The `engine_version` the delivered copy must report:
    /// the linked version for self-exec, the pin for a
    /// supplied archive binary.
    pub fn expected_version(&self) -> &'static str {
        match self {
            EngineDelivery::SelfExec { .. } => BUILDCRAB_LINKED_VERSION,
            EngineDelivery::Supplied { .. } | EngineDelivery::Acquired { .. } => {
                BUILDCRAB_PINNED_VERSION
            }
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
            EngineDelivery::Supplied { .. } | EngineDelivery::Acquired { .. } => {
                vec![BUILDCRAB_CONTAINER_BINARY.to_string()]
            }
        }
    }
}

/// Resolve the engine delivery for a host/target pair. A
/// supplied binary wins on any host of the target arch.
/// Without one, a Linux host of the target arch
/// self-executes; a host that cannot self-execute delivers
/// the acquired pinned binary when `acquired` names its
/// cache path (see [`acquired_binary_path`]), and refuses
/// by name when no pinned release asset exists for the
/// target arch.
pub fn select_engine_delivery(
    host_os: &str,
    host_arch: &str,
    target_arch: &str,
    supplied: Option<PathBuf>,
    current_exe: Option<PathBuf>,
    acquired: Option<PathBuf>,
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
    if host_os == "linux"
        && let Some(exe) = current_exe
    {
        return Ok(EngineDelivery::SelfExec { exe });
    }
    match acquired {
        Some(binary) => Ok(EngineDelivery::Acquired { binary }),
        None => Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "no pinned buildcrab {BUILDCRAB_PINNED_VERSION} release asset for {target_arch}: supply the pinned binary with --buildcrab-binary or build.buildcrab_binary"
            ),
        )),
    }
}

/// One pinned release asset: the Linux tarball for a target
/// arch, with the SHA-256 of the tarball and of the
/// `buildcrab` binary inside it. The checksums are the pin:
/// an acquired copy is trusted because it matches them,
/// never because the download location said so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinnedAsset {
    /// The target arch the binary runs on.
    pub arch: &'static str,
    /// SHA-256 of the release tarball, hex.
    pub tarball_sha256: &'static str,
    /// SHA-256 of the extracted binary, hex.
    pub binary_sha256: &'static str,
}

/// The pinned release assets, one per target arch the
/// release publishes a Linux tarball for.
const PINNED_ASSETS: &[PinnedAsset] = &[
    PinnedAsset {
        arch: "aarch64",
        tarball_sha256: "440f00e73b414cf63a55c24192b9eb81144fcf79d839ceed892db5b103fd0997",
        binary_sha256: "35f02f87ac3319bddb1b7123000c53b3ad352885da6a7cae61c176f2147cb423",
    },
    PinnedAsset {
        arch: "x86_64",
        tarball_sha256: "3ddb18f32368d055c678331910c94f7b0966dbad633370c797834cb07c2a4f5b",
        binary_sha256: "9d3bf034e873403d67b661bf56e66e1011332fec610afd23fe7c2738b75c97b3",
    },
];

/// The pinned release asset for a target arch, when the
/// pinned release publishes one.
pub fn pinned_asset(target_arch: &str) -> Option<PinnedAsset> {
    PINNED_ASSETS
        .iter()
        .find(|asset| asset.arch == target_arch)
        .copied()
}

impl PinnedAsset {
    /// The release tarball's file name.
    pub fn file_name(&self) -> String {
        format!(
            "buildcrab-v{BUILDCRAB_PINNED_VERSION}-{}-unknown-linux-gnu.tar.gz",
            self.arch
        )
    }

    /// Where the pinned release publishes the tarball.
    pub fn url(&self) -> String {
        format!(
            "https://github.com/geckonia/buildcrab/releases/download/v{BUILDCRAB_PINNED_VERSION}/{}",
            self.file_name()
        )
    }
}

/// Where the acquired pinned binary for a target arch lives
/// in the build cache, when a pinned asset exists for it.
/// The path is pure: naming it downloads nothing, so a plan
/// can carry it before the build acquires the binary.
pub fn acquired_binary_path(cache_dir: &std::path::Path, target_arch: &str) -> Option<PathBuf> {
    pinned_asset(target_arch)?;
    Some(
        cache_dir
            .join("buildcrab")
            .join(format!("v{BUILDCRAB_PINNED_VERSION}-{target_arch}"))
            .join("buildcrab"),
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The most bytes an acquired tarball may carry; the
/// pinned tarballs are a few MiB, so this only refuses a
/// download that is not the pinned asset at all.
const ACQUIRE_MAX_TARBALL_BYTES: u64 = 256 * 1024 * 1024;
/// The most bytes the extracted binary may carry.
const ACQUIRE_MAX_BINARY_BYTES: u64 = 512 * 1024 * 1024;

/// Download the pinned tarball: one bounded GET, the same
/// bound and redirect judgement every geectl download
/// carries.
fn fetch_pinned_tarball(asset: &PinnedAsset) -> Result<Vec<u8>, GeectlError> {
    use crate::bounded_get::{
        BoundedGetBytesError, BoundedGetEgress, BoundedGetOptions, fetch_bytes,
    };
    let options = BoundedGetOptions {
        max_bytes: ACQUIRE_MAX_TARBALL_BYTES,
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(300),
        max_redirects: 5,
        egress: BoundedGetEgress::Unrestricted {
            proxy_from_env: true,
        },
        user_agent: Some(format!("geectl/{}", env!("CARGO_PKG_VERSION"))),
        connect_timeout: Some(std::time::Duration::from_secs(30)),
        read_timeout: Some(std::time::Duration::from_secs(60)),
    };
    fetch_bytes(&asset.url(), &options).map_err(|error| {
        let detail = match error {
            BoundedGetBytesError::TooLarge => {
                format!("the download passed {ACQUIRE_MAX_TARBALL_BYTES} bytes")
            }
            BoundedGetBytesError::Failure(failure) => format!("{failure:?}"),
        };
        GeectlError::new(
            ErrorKind::NetworkError,
            format!(
                "cannot acquire the pinned buildcrab {BUILDCRAB_PINNED_VERSION} binary from {}: {detail}; supply it with --buildcrab-binary or build.buildcrab_binary instead",
                asset.url()
            ),
        )
    })
}

/// The `buildcrab` binary inside a verified tarball: the
/// one regular-file entry of that name, bounded. Every
/// other entry is ignored; a tarball without exactly that
/// entry refuses.
fn extract_pinned_binary(tarball: &[u8]) -> Result<Vec<u8>, GeectlError> {
    use std::io::Read;
    let refuse = |detail: String| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "the pinned buildcrab {BUILDCRAB_PINNED_VERSION} tarball {detail}; refusing the acquired binary"
            ),
        )
    };
    let decoder = flate2::read::GzDecoder::new(tarball);
    let mut archive = tar::Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|e| refuse(format!("cannot be read: {e}")))?;
    let mut binary: Option<Vec<u8>> = None;
    for entry in entries {
        let mut entry = entry.map_err(|e| refuse(format!("cannot be read: {e}")))?;
        let path = entry
            .path()
            .map_err(|e| refuse(format!("carries an unreadable entry path: {e}")))?;
        if path.as_ref() != std::path::Path::new("buildcrab") {
            continue;
        }
        if !entry.header().entry_type().is_file() {
            return Err(refuse("carries a non-file buildcrab entry".to_string()));
        }
        if binary.is_some() {
            return Err(refuse("carries two buildcrab entries".to_string()));
        }
        let mut bytes = Vec::new();
        entry
            .by_ref()
            .take(ACQUIRE_MAX_BINARY_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| refuse(format!("buildcrab entry cannot be read: {e}")))?;
        if bytes.len() as u64 > ACQUIRE_MAX_BINARY_BYTES {
            return Err(refuse(format!(
                "buildcrab entry passed {ACQUIRE_MAX_BINARY_BYTES} bytes"
            )));
        }
        binary = Some(bytes);
    }
    binary.ok_or_else(|| refuse("carries no buildcrab entry".to_string()))
}

/// Ensure the acquired pinned binary for a target arch is
/// in the build cache, verified against the pin, and
/// return its path. A cached copy is reused only when its
/// checksum still matches the pin; anything else
/// re-acquires. The tarball checksum and the extracted
/// binary checksum both verify before the binary lands,
/// by rename from a sibling temporary, so a partial or
/// unverified copy never sits at the cache path.
pub fn ensure_acquired_binary(
    cache_dir: &std::path::Path,
    target_arch: &str,
) -> Result<PathBuf, GeectlError> {
    let asset = pinned_asset(target_arch).ok_or_else(|| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "no pinned buildcrab {BUILDCRAB_PINNED_VERSION} release asset for {target_arch}: supply the pinned binary with --buildcrab-binary or build.buildcrab_binary"
            ),
        )
    })?;
    ensure_acquired_asset(cache_dir, &asset, &fetch_pinned_tarball)
}

fn ensure_acquired_asset(
    cache_dir: &std::path::Path,
    asset: &PinnedAsset,
    fetch: &dyn Fn(&PinnedAsset) -> Result<Vec<u8>, GeectlError>,
) -> Result<PathBuf, GeectlError> {
    let path = cache_dir
        .join("buildcrab")
        .join(format!("v{BUILDCRAB_PINNED_VERSION}-{}", asset.arch))
        .join("buildcrab");
    if let Ok(cached) = std::fs::read(&path)
        && sha256_hex(&cached) == asset.binary_sha256
    {
        return Ok(path);
    }
    let tarball = fetch(asset)?;
    if sha256_hex(&tarball) != asset.tarball_sha256 {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "the acquired buildcrab {} tarball checksum does not match the pin {}; refusing it",
                asset.file_name(),
                asset.tarball_sha256
            ),
        ));
    }
    let binary = extract_pinned_binary(&tarball)?;
    if sha256_hex(&binary) != asset.binary_sha256 {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "the buildcrab binary inside {} does not match the pinned checksum {}; refusing it",
                asset.file_name(),
                asset.binary_sha256
            ),
        ));
    }
    let dir = path.parent().expect("the cache path has a parent");
    std::fs::create_dir_all(dir).map_err(|e| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!("cannot create the buildcrab cache {}: {e}", dir.display()),
        )
    })?;
    let temporary = dir.join(format!(".buildcrab-{}-tmp", std::process::id()));
    let install = (|| -> std::io::Result<()> {
        std::fs::write(&temporary, &binary)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o755))?;
        }
        std::fs::rename(&temporary, &path)
    })();
    if let Err(e) = install {
        let _ = std::fs::remove_file(&temporary);
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "cannot install the acquired buildcrab binary at {}: {e}",
                path.display()
            ),
        ));
    }
    Ok(path)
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
/// execution mode. The list is a parity record, not a gate: an
/// empty list, or a target absent from it, still builds, and
/// only unmodelled semantics refuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimedEntry {
    pub format: String,
    pub distro: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arches: Vec<String>,
    pub mode: String,
    /// Intentional divergences from stock for this entry,
    /// named in full; empty when there are none. Part of the
    /// parity record: carried whole, never dropped, and a
    /// malformed list refuses the info document.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waived_differences: Vec<String>,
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
            // Waived differences are descriptive text in
            // published info output, so they are bounded and
            // credential-free, mirroring the engine contract:
            // bounded count and length, trimmed non-blank,
            // duplicate-free, and no URL/userinfo/query/
            // fragment or label:secret shape.
            let mut waived_seen = BTreeSet::new();
            if claimed.waived_differences.len() > 16
                || claimed.waived_differences.iter().any(|waived| {
                    waived.len() > 128
                        || waived.trim() != waived
                        || waived.is_empty()
                        || waived.chars().any(|c| {
                            c.is_control() || matches!(c, '@' | '?' | '#' | ':' | '/' | '\\')
                        })
                        || !waived_seen.insert(waived.as_str())
                })
            {
                return Err(format!(
                    "claimed entry waived differences are blank, repeated, unbounded, or credential-shaped for backend {:?}",
                    backend.id
                ));
            }
            let key = (
                claimed.format.as_str(),
                claimed.distro.as_str(),
                claimed.release.as_deref(),
                claimed.arches.clone(),
                claimed.mode.as_str(),
                claimed.waived_differences.clone(),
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
/// are not checked here: they record proven parity and never
/// gate execution, so a caller-side check could only invent a
/// refusal the engine does not make. Unmodelled semantics
/// refuse in the engine's verdict, by name.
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
            select_engine_delivery("linux", "x86_64", "x86_64", None, Some(exe.clone()), None)
                .unwrap();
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
    fn delivery_macos_acquires_the_pinned_binary() {
        // A macOS geectl binary is Mach-O: it cannot run in
        // the Linux build container, so delivery is the
        // acquired pinned binary at its cache path, probed
        // against the pin.
        let cache = PathBuf::from("/cache");
        let acquired = acquired_binary_path(&cache, "aarch64").unwrap();
        let delivery = select_engine_delivery(
            "macos",
            "aarch64",
            "aarch64",
            None,
            Some(PathBuf::from("/opt/homebrew/bin/geectl")),
            Some(acquired.clone()),
        )
        .unwrap();
        assert_eq!(delivery, EngineDelivery::Acquired { binary: acquired });
        assert_eq!(delivery.kind(), EngineDeliveryKind::Acquired);
        assert_eq!(delivery.expected_version(), BUILDCRAB_PINNED_VERSION);
    }

    #[test]
    fn delivery_without_pinned_asset_refuses_named() {
        // No pinned release asset for the arch and no
        // supplied binary: the refusal names the
        // supplied-binary path.
        assert!(pinned_asset("riscv64").is_none());
        let err = select_engine_delivery(
            "macos",
            "riscv64",
            "riscv64",
            None,
            Some(PathBuf::from("/opt/homebrew/bin/geectl")),
            acquired_binary_path(&PathBuf::from("/cache"), "riscv64"),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("riscv64"), "{}", err.context);
        assert!(
            err.context.contains("--buildcrab-binary"),
            "{}",
            err.context
        );
    }

    #[test]
    fn delivery_supplied_binary_wins_on_any_host() {
        // The explicit binary wins even on Linux, and it is
        // probed against the pin, not the linked version.
        for os in ["linux", "macos"] {
            let binary = PathBuf::from("/opt/buildcrab/buildcrab");
            let delivery = select_engine_delivery(
                os,
                "aarch64",
                "aarch64",
                Some(binary.clone()),
                Some(PathBuf::from("/usr/bin/geectl")),
                acquired_binary_path(&PathBuf::from("/cache"), "aarch64"),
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
        // Cross-arch: neither the current executable nor an
        // acquired binary runs as the target-arch engine on
        // this host; the container arch is the target arch.
        for supplied in [None, Some(PathBuf::from("/opt/buildcrab/buildcrab"))] {
            let err = select_engine_delivery(
                "linux",
                "x86_64",
                "aarch64",
                supplied,
                Some(PathBuf::from("/usr/bin/geectl")),
                acquired_binary_path(&PathBuf::from("/cache"), "aarch64"),
            )
            .unwrap_err();
            assert!(err.context.contains("x86_64"), "{}", err.context);
            assert!(err.context.contains("aarch64"), "{}", err.context);
        }
    }

    #[test]
    fn delivery_linux_without_current_exe_acquires() {
        let acquired = acquired_binary_path(&PathBuf::from("/cache"), "x86_64").unwrap();
        let delivery = select_engine_delivery(
            "linux",
            "x86_64",
            "x86_64",
            None,
            None,
            Some(acquired.clone()),
        )
        .unwrap();
        assert_eq!(delivery, EngineDelivery::Acquired { binary: acquired });
    }

    fn fixture_tarball(binary: &[u8]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(binary.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, "buildcrab", binary)
            .unwrap();
        let tar_bytes = builder.into_inner().unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        use std::io::Write;
        encoder.write_all(&tar_bytes).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn acquire_verifies_checksums_and_reuses_the_cache() {
        let dir = crate::env::temp_dir().join(format!(
            "geectl-acquire-test-{}-verified",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let binary = b"pinned-engine-bytes";
        let tarball = fixture_tarball(binary);
        // The fixture asset carries the fixture checksums:
        // the same verification the shipped pin runs.
        let tarball_sha = sha256_hex(&tarball);
        let binary_sha = sha256_hex(binary);
        let asset = PinnedAsset {
            arch: "aarch64",
            tarball_sha256: Box::leak(tarball_sha.into_boxed_str()),
            binary_sha256: Box::leak(binary_sha.into_boxed_str()),
        };
        let fetched = std::cell::Cell::new(0);
        let fetch = |_: &PinnedAsset| {
            fetched.set(fetched.get() + 1);
            Ok(tarball.clone())
        };
        let path = ensure_acquired_asset(&dir, &asset, &fetch).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), binary);
        assert_eq!(fetched.get(), 1);
        // A verified cache copy is reused without fetching.
        let again = ensure_acquired_asset(&dir, &asset, &fetch).unwrap();
        assert_eq!(again, path);
        assert_eq!(fetched.get(), 1);
        // A tampered cache copy re-acquires instead of
        // being delivered.
        std::fs::write(&path, b"tampered").unwrap();
        ensure_acquired_asset(&dir, &asset, &fetch).unwrap();
        assert_eq!(fetched.get(), 2);
        assert_eq!(std::fs::read(&path).unwrap(), binary);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acquire_refuses_a_checksum_mismatch() {
        let dir = crate::env::temp_dir().join(format!(
            "geectl-acquire-test-{}-mismatch",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let asset = pinned_asset("aarch64").unwrap();
        let fetch = |_: &PinnedAsset| Ok(fixture_tarball(b"not-the-pin"));
        let err = ensure_acquired_asset(&dir, &asset, &fetch).unwrap_err();
        assert!(err.context.contains("checksum"), "{}", err.context);
        assert!(
            !acquired_binary_path(&dir, "aarch64").unwrap().exists(),
            "an unverified binary never lands at the cache path"
        );
        let _ = std::fs::remove_dir_all(&dir);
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
                    "mode": "engine-root",
                    "waived_differences": ["scheduler incarnation"]
                }]
            }]
        });
        let parsed = parse_info(&base.to_string()).unwrap();
        assert_eq!(
            parsed.backends[0].claimed[0].waived_differences,
            ["scheduler incarnation"]
        );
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
        // Waived differences are bounded, trimmed, unique,
        // and credential-free.
        for waived in [
            serde_json::json!([""]),
            serde_json::json!([" padded"]),
            serde_json::json!(["same", "same"]),
            serde_json::json!(["label:secret"]),
            serde_json::json!(["https://example.invalid/x"]),
            serde_json::json!(vec!["x".repeat(129)]),
            serde_json::json!((0..17).map(|i| format!("w{i}")).collect::<Vec<_>>()),
        ] {
            let mut v = base.clone();
            v["backends"][0]["claimed"][0]["waived_differences"] = waived;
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
