//! The auth seam and credential validation.
//!
//! This module is the credential design: the providers that supply
//! credentials from environment variables or mounted secret files,
//! and the validation that keeps a malformed credential from
//! reaching an Authorization header. It deliberately stores no
//! credentials — the one stored session token is the OBS
//! session cookie, persisted only on opt-in (see
//! `crate::session_cookie`) — and reads
//! none from a config file, a prompt, or
//! `/dev/tty`: providers supply credentials from environment
//! variables or mounted secret files, and the HTTP client applies
//! them. A `.env` file in the working directory is an
//! environment-variable source, not a config file: with explicit
//! opt-in (see [`load_dotenv`]) it merges into the environment
//! snapshot (see [`snapshot_env`]). There is no
//! plaintext fallback and no obfuscation option, and a
//! credential-shaped value in a config file is a refusal to run
//! (see the design doc and `crate::config`).
//!
//! Credential types covered:
//! - OBS: username + SSH key (Signature auth, see
//!   `crate::signature_auth`) — the preferred form. For
//!   api.opensuse.org the public key registers in SUSE ID
//!   (id.suse.com, Settings → Credentials → Keys), not on the
//!   OBS profile; the server then challenges `Signature` and
//!   no password crosses the wire. Username/password (Basic
//!   auth) is a fallback only. An API token (Bearer) serves
//!   instances supporting it: api.opensuse.org rejects Bearer,
//!   because OBS tokens are trigger-scoped only, not a general
//!   API credential.
//! - Gitea: API token (Bearer), plus SSH keys for git operations.
//!
//! Precedence within one OBS scope: an SSH key first, then a
//! configured token, then a username/password pair. A password
//! source beside an SSH key in one scope is refused outright
//! (a `ConfigError` naming the variables to unset), never
//! silently preferred, ignored, or fallen back to: leaving a
//! password configured beside the mandated SSH key is the
//! lockout risk this ordering removes. A 401 on the winning
//! credential fails closed — never a silent retry with a
//! lower-precedence one — and a token is never printed or
//! logged: [`Credentials`] redacts it in `Debug`, the debug
//! channel prints no headers, and error messages name the
//! variable, never the value.
//!
//! A consumer that must select, pass through, mount, or
//! fingerprint exactly the credential resolution picks reads
//! a [`ResolvedCredential`] descriptor — effective scope,
//! winning form, source variable(s) with their origins
//! (process environment vs the opt-in `.env` file), file
//! path, SSH key kind and agent dependency, no secret
//! values — from the `*_descriptor` entry points below,
//! instead of mirroring the precedence rules. The descriptor
//! is built in the same pass that resolves the credential,
//! so the two cannot diverge. A descriptor read back from
//! storage is untrusted — a report/fingerprint, not an
//! authorization to pass through or mount: see
//! [`ResolvedCredential`].
//!
//! [`NoAuth`] is the only provider that supplies no credentials.
//! It exists for the HTTP client's unauthenticated sub-reads
//! (published-repo mirrors) and test harnesses; no OBS or
//! Gitea operation resolves through it — the operation-level
//! resolvers below refuse a missing credential with
//! `MissingCredentials`, reads included.

use crate::error::{ErrorKind, GeectlError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
#[cfg(not(test))]
use std::sync::OnceLock;

/// A secret credential value: a password, a token, an API key.
///
/// The wrapper is the boundary that keeps a secret out of logs,
/// errors, and debug output by construction: it has no `Display`,
/// its `Debug` is always `[redacted]`, it does not serialize, and
/// the value is reachable only through [`SecretValue::expose`],
/// called where the credential crosses the wire (an
/// `Authorization` header, a token query parameter the API
/// requires) or where the user explicitly asked to see a token
/// they just created. Everything else — descriptors, errors,
/// warnings — carries variable names and logins, never this type.
///
/// Constructing one from a `String` or `&str` is allowed (a caller
/// handing geectl a credential it already holds); formatting one
/// is not.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SecretValue(String);

impl SecretValue {
    /// The secret itself, for the wire boundary only. Every call
    /// site is a place the value leaves the process or is shown
    /// to the user on request; a new call site needs that
    /// justification in review.
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether the secret is empty, without exposing it.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[redacted]")
    }
}

impl From<String> for SecretValue {
    fn from(value: String) -> Self {
        SecretValue(value)
    }
}

impl From<&str> for SecretValue {
    fn from(value: &str) -> Self {
        SecretValue(value.to_string())
    }
}

/// Comparison without exposure: a test (or a caller checking a
/// credential it already holds) can compare against a known value
/// without the secret entering a format string — a failed
/// `assert_eq!` prints the redacted `Debug`, never the value.
impl PartialEq<str> for SecretValue {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for SecretValue {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// Parsing a secret from a command-line flag: infallible, the
/// value is validated where it is used, and the wrapper keeps it
/// out of the derived `Debug` of the parsed command.
impl std::str::FromStr for SecretValue {
    type Err = std::convert::Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(SecretValue(value.to_string()))
    }
}

/// The name of an environment variable that carries a
/// credential — never the credential itself.
///
/// Diagnostics name variables constantly ("set X or unset Y").
/// This type keeps a variable name distinct from the
/// [`SecretValue`] resolution returns for it: it formats as the
/// name, and it is crate-private so no caller can construct one
/// from a resolved value.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct EnvVarName(String);

impl EnvVarName {
    /// The variable name, for lookup and diagnostics.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for EnvVarName {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EnvVarName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for EnvVarName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EnvVarName({:?})", self.0)
    }
}

impl From<&str> for EnvVarName {
    fn from(value: &str) -> Self {
        EnvVarName(value.to_string())
    }
}

impl From<String> for EnvVarName {
    fn from(value: String) -> Self {
        EnvVarName(value)
    }
}

/// The credentials a provider supplies, as data. The HTTP client applies
/// them to a request; the provider never touches a request itself.
///
/// This type deliberately does NOT derive `Debug`: it carries secrets
/// (password, token), and a derived `Debug` would print them into any
/// log line or error that formats the value. The manual `Debug` below
/// shows the variant and the non-secret fields, and redacts the secrets.
#[derive(Clone)]
pub enum Credentials {
    /// No credentials configured.
    None,
    /// Username and password, sent as HTTP Basic auth.
    Basic {
        username: String,
        password: SecretValue,
    },
    /// An API token, sent as a Bearer token.
    Bearer { token: SecretValue },
    /// An SSH key, for git operations only. It cannot authenticate an
    /// HTTP request — the HTTP client refuses it (see `http.rs`).
    SshKey { path: PathBuf },
    /// A username and an SSH key, sent as HTTP Signature auth
    /// (see `crate::signature_auth`): the client signs the
    /// server's `(created)` challenge with the key, and no
    /// password crosses the wire. The username is the OBS login
    /// the public key is registered to — for api.opensuse.org,
    /// registered in SUSE ID (id.suse.com, Settings →
    /// Credentials → Keys), not on the OBS profile.
    Signature { username: String, key: SignatureKey },
}

/// Which SSH key signs an OBS Signature challenge: a key file
/// (a private key, or a public key whose private half an agent
/// holds), or an agent-held key named by its `SHA256:`
/// fingerprint, selected over `SSH_AUTH_SOCK` at signing time.
#[derive(Clone)]
pub enum SignatureKey {
    File(PathBuf),
    Fingerprint(String),
}

impl SignatureKey {
    /// The key named for a human: the file path, or the
    /// fingerprint. Neither is a secret.
    pub fn describe(&self) -> String {
        match self {
            SignatureKey::File(path) => format!("SSH key {}", path.display()),
            SignatureKey::Fingerprint(fingerprint) => {
                format!("SSH agent key {fingerprint}")
            }
        }
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Credentials::None => write!(f, "None"),
            Credentials::Basic { username, .. } => f
                .debug_struct("Basic")
                .field("username", username)
                .field("password", &"[redacted]")
                .finish(),
            Credentials::Bearer { .. } => f
                .debug_struct("Bearer")
                .field("token", &"[redacted]")
                .finish(),
            Credentials::SshKey { path } => f.debug_struct("SshKey").field("path", path).finish(),
            Credentials::Signature { username, key } => f
                .debug_struct("Signature")
                .field("username", username)
                .field("key", &key.describe())
                .finish(),
        }
    }
}

impl Credentials {
    /// The username, when these credentials carry one: the OBS
    /// login the server records as a request's creator. None for
    /// `None`, Bearer, and a git SSH key — the credential value
    /// itself carries no username.
    pub fn username(&self) -> Option<&str> {
        match self {
            Credentials::Basic { username, .. } | Credentials::Signature { username, .. } => {
                Some(username)
            }
            Credentials::None | Credentials::Bearer { .. } | Credentials::SshKey { .. } => None,
        }
    }
}

/// The credential scope a resolution effectively read: the
/// plain variables, or one instance alias's variables. The
/// scope is the resolver's selection, not the caller's guess:
/// a matching alias carrying anything wins wholesale, the
/// plain scope serves the configured default, and another
/// instance's credentials are never forwarded (see
/// [`resolve_obs_for_url`]).
///
/// The serialized spelling (`plain` / `{"alias": "..."}`) is
/// a stable contract, pinned by explicit serde names: a
/// stored descriptor stays readable across renames of the
/// Rust variants.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialScope {
    /// The plain variables (`GEECTL_OBS_*`, `GEECTL_GITEA_*`,
    /// `GEECTL_SCM_*` without an alias suffix).
    Plain,
    /// One instance alias's variables
    /// (`GEECTL_OBS_*_<ALIAS>` and friends), the alias as
    /// written in the config's `[instances]` table.
    Alias(String),
}

impl CredentialScope {
    /// The instance alias, when this is an alias scope.
    pub fn alias(&self) -> Option<&str> {
        match self {
            CredentialScope::Plain => None,
            CredentialScope::Alias(alias) => Some(alias),
        }
    }

    /// Whether this is the plain-variable scope.
    pub fn is_plain(&self) -> bool {
        matches!(self, CredentialScope::Plain)
    }

    /// The env-var suffix this scope's variables carry: empty
    /// for the plain scope, `_<ALIAS>` (uppercased) for an
    /// alias scope — the one spelling every variable name in
    /// a descriptor is checked against.
    fn var_suffix(&self) -> String {
        match self {
            CredentialScope::Plain => String::new(),
            CredentialScope::Alias(alias) => format!("_{}", alias.to_ascii_uppercase()),
        }
    }
}

/// The credential form that won resolution. Within one OBS
/// scope the precedence is Signature, then Bearer, then
/// Basic, and a password beside an SSH key is refused rather
/// than described as either form; the Gitea and SCM forms
/// are the single forms their resolvers read.
///
/// The serialized spelling is the [`Self::as_str`] name,
/// pinned by explicit serde names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialForm {
    /// OBS username + SSH key (HTTP Signature, preferred).
    ObsSignature,
    /// OBS API token (Bearer).
    ObsBearer,
    /// OBS username/password (Basic, fallback only).
    ObsBasic,
    /// Gitea API token (Bearer).
    GiteaBearer,
    /// Gitea SSH private key, for git operations.
    GiteaSshKey,
    /// SCM personal access token.
    ScmToken,
}

impl CredentialForm {
    /// The stable name of the form, for a consumer's
    /// fingerprint or status reference: naming the form
    /// never names a secret.
    pub fn as_str(&self) -> &'static str {
        match self {
            CredentialForm::ObsSignature => "obs-signature",
            CredentialForm::ObsBearer => "obs-bearer",
            CredentialForm::ObsBasic => "obs-basic",
            CredentialForm::GiteaBearer => "gitea-bearer",
            CredentialForm::GiteaSshKey => "gitea-ssh-key",
            CredentialForm::ScmToken => "scm-token",
        }
    }
}

/// Where one descriptor variable's value came from. The
/// `Env*` entry points resolve from a snapshot that merges
/// the opt-in `.env` file under the process environment, so
/// a variable name alone does not say where a passthrough
/// reads the value: a `.env`-only credential is absent from
/// the process environment, and exposing exactly the named
/// variables from there passes nothing. The origin is
/// recorded per variable, so a live descriptor is
/// sufficient for passthrough and fingerprinting without
/// mirroring the merge: process-environment and `.env`
/// supplies of the same variable fingerprint differently.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialVarOrigin {
    /// The real process environment.
    ProcessEnv,
    /// The opt-in `.env` file (`GEECTL_DOTENV=1`), filling a
    /// name the process environment leaves unset.
    Dotenv,
    /// A caller-supplied [`VarLookup`]: the plain `resolve_*`
    /// entry points resolve from the caller's own lookup, so
    /// the origin is the caller's to know — the descriptor
    /// records that honestly instead of guessing process
    /// environment. The `Env*` entry points always record
    /// [`Self::ProcessEnv`] or [`Self::Dotenv`].
    CallerSupplied,
}

impl CredentialVarOrigin {
    /// The stable name of the origin, matching the
    /// serialized spelling.
    pub fn as_str(&self) -> &'static str {
        match self {
            CredentialVarOrigin::ProcessEnv => "process-env",
            CredentialVarOrigin::Dotenv => "dotenv",
            CredentialVarOrigin::CallerSupplied => "caller-supplied",
        }
    }
}

/// One variable that supplied part of the winning
/// credential, with the origin its value was read from.
/// The name is a credential variable name (or
/// [`SSH_AGENT_SOCKET_VAR`] in a passthrough list), never a
/// value. A standalone value read back from storage is
/// untrusted the same way a read-back
/// [`ResolvedCredential`] is: read-back accepts any
/// credential-shaped name, so a stored passthrough list
/// authorizes nothing — re-resolve live and expose the
/// fresh resolution's variables.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct CredentialSourceVar {
    #[serde(rename = "name")]
    name: String,
    #[serde(rename = "origin")]
    origin: CredentialVarOrigin,
}

impl CredentialSourceVar {
    fn new(name: String, origin: CredentialVarOrigin) -> Self {
        CredentialSourceVar { name, origin }
    }

    /// The variable name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Where the variable's value was read from.
    pub fn origin(&self) -> CredentialVarOrigin {
        self.origin
    }
}

impl<'de> Deserialize<'de> for CredentialSourceVar {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // Read-back shape validation only: a source variable
        // must at least be a credential-shaped name (the exact
        // form/scope match is ResolvedCredential's check).
        // This does not make a stored variable trusted for
        // passthrough — any `GEECTL_*` name or the agent
        // socket variable passes; see ResolvedCredential's
        // trust boundary.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Shadow {
            name: String,
            origin: CredentialVarOrigin,
        }
        let shadow = Shadow::deserialize(deserializer)?;
        if !is_credential_var_name(&shadow.name) {
            return Err(serde::de::Error::custom(format!(
                "not a credential variable name: {:?}",
                shadow.name
            )));
        }
        Ok(CredentialSourceVar {
            name: shadow.name,
            origin: shadow.origin,
        })
    }
}

/// Whether `name` is shaped like a variable a descriptor
/// may name: a `GEECTL_*` credential variable, or the SSH
/// agent socket variable a passthrough list carries.
fn is_credential_var_name(name: &str) -> bool {
    if name == SSH_AGENT_SOCKET_VAR {
        return true;
    }
    name.strip_prefix("GEECTL_").is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    })
}

/// The environment variable naming the SSH agent socket.
/// Signing with an agent-held key (a fingerprint, or a
/// public-key file whose private half the agent holds)
/// reaches the agent through this variable, so it is part
/// of the passthrough set for those forms — see
/// [`ResolvedCredential::agent_socket_var`]. It is read
/// from the process environment by the signing child; the
/// `.env` merge never supplies it.
pub const SSH_AGENT_SOCKET_VAR: &str = "SSH_AUTH_SOCK";

/// Which SSH key a key-carrying credential names, and so
/// what signing additionally needs: an unencrypted
/// private-key file signs alone, a public-key file needs
/// the agent (or the private half beside it), and a
/// fingerprint names an agent-held key outright. A
/// descriptor that did not distinguish these would send a
/// consumer mounting exactly the named file to a signing
/// failure it cannot diagnose. The kind does not
/// distinguish an encrypted private-key file or a
/// security-key (`sk-*`) handle file from an unencrypted
/// private key: all three are [`Self::PrivateKeyFile`],
/// and signing with the first two additionally needs the
/// passphrase or the security-key device (geectl itself
/// cannot sign with an encrypted key file — it never
/// prompts).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SshKeyKind {
    /// A private-key file: mounting the file names the
    /// key. An encrypted file or a security-key handle
    /// still needs its passphrase or device to sign (see
    /// the enum doc).
    PrivateKeyFile,
    /// A public-key file: the private half lives in an
    /// agent (reached via [`SSH_AGENT_SOCKET_VAR`]) or
    /// beside the public file (see
    /// [`ResolvedCredential::companion_private_key_path`]).
    PublicKeyFile,
    /// An agent-held key named by its `SHA256:` fingerprint:
    /// no file, signing reaches the agent via
    /// [`SSH_AGENT_SOCKET_VAR`].
    AgentFingerprint,
}

impl SshKeyKind {
    /// The stable name of the kind, matching the serialized
    /// spelling.
    pub fn as_str(&self) -> &'static str {
        match self {
            SshKeyKind::PrivateKeyFile => "private-key-file",
            SshKeyKind::PublicKeyFile => "public-key-file",
            SshKeyKind::AgentFingerprint => "agent-fingerprint",
        }
    }

    /// Whether signing with this kind reaches an SSH agent
    /// and so depends on [`SSH_AGENT_SOCKET_VAR`].
    pub fn needs_agent(&self) -> bool {
        matches!(
            self,
            SshKeyKind::PublicKeyFile | SshKeyKind::AgentFingerprint
        )
    }
}

/// The serialized descriptor format version this build
/// writes and reads. A stored descriptor of any other
/// version is refused on read-back rather than silently
/// reinterpreted.
const RESOLVED_CREDENTIAL_VERSION: u32 = 1;

/// A resolved credential described without its secret: the
/// effective scope, the winning form, and the variable(s)
/// that supplied it, each with its origin. A consumer that
/// must select, pass through, mount, or fingerprint exactly
/// the credential geectl resolves — and no shadowed scope's
/// or losing form's — reads this instead of mirroring the
/// precedence rules.
///
/// No field carries a secret value, and none carries the
/// username value: `Debug` and the serialized form are safe
/// to log and to fingerprint. Resolution validates the
/// winning credential exactly as the credential resolvers
/// do (a set-but-blank or malformed winning value fails
/// closed, a missing one is `MissingCredentials` on the
/// strict entry points), so a descriptor never describes a
/// credential the resolver would refuse.
///
/// The fields are private and read-back is validating,
/// but only for shape: a stored descriptor whose form,
/// scope, source variables, file path, fingerprint, or
/// key kind are inconsistent with each other — a
/// combination no resolver produces — is refused by
/// `Deserialize`. Shape validation cannot tell a genuine
/// descriptor from a consistent forgery: another instance
/// alias's variables, or an arbitrary absolute file path
/// in place of the secret file, are exactly the shape a
/// resolver produces for that alias or file, so they read
/// back accepted. The serialized field and variant names
/// are pinned, and a `version` field versions the format.
///
/// # Trust boundary
///
/// A descriptor from a live resolution — returned by a
/// `*_descriptor` / `*_with_descriptor` entry point in
/// this process — describes the credential that resolution
/// just validated, and its passthrough set and file path
/// are the ones to expose or mount. A descriptor read
/// back from storage (deserialized, however it was stored)
/// is **untrusted**: it is a report and a fingerprint,
/// not an authorization. Never pass through or mount what
/// a read-back descriptor names. Before exposing or
/// mounting anything, re-resolve live for the same
/// destination and act on the fresh descriptor; compare
/// the stored one against it only to detect that the
/// supply changed:
///
/// ```text
/// // stored: read back from disk — report/fingerprint only
/// let live =
///     EnvObsAuth::descriptor_for_url(url, default_url, instances)?;
/// if live != stored { /* the credential supply changed */ }
/// expose(live.passthrough_vars()); // never stored's
/// mount(live.file_path());         // never stored's
/// ```
///
/// The same boundary covers a standalone
/// [`CredentialSourceVar`] read back on its own: any
/// credential-shaped name passes its read-back check, so a
/// stored passthrough list authorizes nothing either.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct ResolvedCredential {
    #[serde(rename = "version")]
    version: u32,
    #[serde(rename = "effective_scope")]
    effective_scope: CredentialScope,
    #[serde(rename = "winning_form")]
    winning_form: CredentialForm,
    #[serde(rename = "source_var")]
    source_var: CredentialSourceVar,
    #[serde(rename = "username_var")]
    username_var: Option<CredentialSourceVar>,
    #[serde(rename = "file_path")]
    file_path: Option<PathBuf>,
    #[serde(rename = "key_fingerprint")]
    key_fingerprint: Option<String>,
    #[serde(rename = "key_kind")]
    key_kind: Option<SshKeyKind>,
}

impl ResolvedCredential {
    /// Build the descriptor of one resolution. Internal:
    /// only the resolvers construct descriptors, in the same
    /// pass that validates the credential. Origins start as
    /// [`CredentialVarOrigin::CallerSupplied`]; the `Env*`
    /// entry points stamp the snapshot origins over them.
    /// A relative `file_path` is absolutized against the
    /// current directory, so mounting or fingerprinting it
    /// from another directory names the same file the
    /// resolver read.
    fn new(
        effective_scope: CredentialScope,
        winning_form: CredentialForm,
        source_var: String,
        username_var: Option<String>,
        file_path: Option<PathBuf>,
        key_fingerprint: Option<String>,
        key_kind: Option<SshKeyKind>,
    ) -> Self {
        ResolvedCredential {
            version: RESOLVED_CREDENTIAL_VERSION,
            effective_scope,
            winning_form,
            source_var: CredentialSourceVar::new(source_var, CredentialVarOrigin::CallerSupplied),
            username_var: username_var
                .map(|name| CredentialSourceVar::new(name, CredentialVarOrigin::CallerSupplied)),
            file_path: file_path.map(|path| absolutize(&path)),
            key_fingerprint,
            key_kind,
        }
    }

    /// Stamp the snapshot origins over the caller-supplied
    /// placeholders: the `Env*` entry points resolve from
    /// one snapshot, so the origin map is that same
    /// snapshot's — the descriptor cannot name an origin
    /// the resolution did not read from. Every variable the
    /// descriptor names was read from that snapshot, so its
    /// origin is present by construction; a missing name is
    /// a wiring bug and fails closed instead of silently
    /// leaving [`CredentialVarOrigin::CallerSupplied`] on an
    /// `Env*` descriptor.
    fn stamp_origins(&mut self, origins: &HashMap<String, CredentialVarOrigin>) {
        self.source_var.origin = *origins
            .get(&self.source_var.name)
            .expect("descriptor source variable was read from the stamped snapshot");
        if let Some(username_var) = &mut self.username_var {
            username_var.origin = *origins
                .get(&username_var.name)
                .expect("descriptor username variable was read from the stamped snapshot");
        }
    }

    /// The descriptor format version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The scope the winning credential was read from.
    pub fn effective_scope(&self) -> &CredentialScope {
        &self.effective_scope
    }

    /// The form that won precedence in that scope.
    pub fn winning_form(&self) -> CredentialForm {
        self.winning_form
    }

    /// The variable that supplied the secret or key: the
    /// value variable (`GEECTL_OBS_PASSWORD`), the file
    /// variable (`GEECTL_OBS_PASSWORD_FILE`), or the SSH-key
    /// variable (`GEECTL_OBS_SSH_KEY`), in the effective
    /// scope's spelling.
    pub fn source_var(&self) -> &str {
        &self.source_var.name
    }

    /// Where [`Self::source_var`]'s value was read from.
    pub fn source_var_origin(&self) -> CredentialVarOrigin {
        self.source_var.origin
    }

    /// The username variable beside [`Self::source_var`],
    /// for the forms that carry a username (OBS Signature
    /// and Basic); `None` for token and git-key forms.
    pub fn username_var(&self) -> Option<&str> {
        self.username_var.as_ref().map(|var| var.name.as_str())
    }

    /// Where [`Self::username_var`]'s value was read from,
    /// when the form carries a username.
    pub fn username_var_origin(&self) -> Option<CredentialVarOrigin> {
        self.username_var.as_ref().map(|var| var.origin)
    }

    /// The file the winning credential lives in, when the
    /// source is file-backed: a secret file named by a
    /// `_FILE` variable, or an SSH key file, absolutized at
    /// resolution (no symlink resolution); only a working
    /// directory that cannot be read leaves the configured
    /// relative spelling. `None` when the secret is the
    /// source variable's own value, and for a Signature
    /// credential naming an agent-held key by fingerprint
    /// (see [`Self::key_fingerprint`]). Mount this only
    /// from a live resolution — a read-back descriptor's
    /// path is untrusted (see the type doc). A path that is
    /// not valid UTF-8 cannot be serialized in a text
    /// format (JSON serialization fails rather than
    /// lossy-converting), so such a descriptor is live-only.
    pub fn file_path(&self) -> Option<&Path> {
        self.file_path.as_deref()
    }

    /// The `SHA256:` fingerprint naming an agent-held key,
    /// for a Signature credential with no key file. A
    /// fingerprint is a public-key identifier, not a secret.
    pub fn key_fingerprint(&self) -> Option<&str> {
        self.key_fingerprint.as_deref()
    }

    /// Which SSH key the credential names, for the
    /// key-carrying forms (OBS Signature, Gitea SSH key);
    /// `None` for password and token forms.
    pub fn key_kind(&self) -> Option<SshKeyKind> {
        self.key_kind
    }

    /// The agent socket variable signing depends on, when
    /// the key kind reaches an agent (a public-key file or
    /// an agent fingerprint): [`SSH_AGENT_SOCKET_VAR`],
    /// read from the process environment. `None` when the
    /// credential signs or authenticates without an agent.
    pub fn agent_socket_var(&self) -> Option<&'static str> {
        self.key_kind
            .filter(|kind| kind.needs_agent())
            .map(|_| SSH_AGENT_SOCKET_VAR)
    }

    /// The private-key path beside a public-key file
    /// (`id_ed25519.pub` → `id_ed25519`; a certificate file
    /// `id_ed25519-cert.pub` → `id_ed25519` too), when the
    /// key kind is [`SshKeyKind::PublicKeyFile`] and the
    /// file name carries the `.pub` suffix: signing uses
    /// the agent or this companion file, so a mount that
    /// must work without the agent mounts both. The
    /// companion may not exist — the agent may be the
    /// private half's only home.
    pub fn companion_private_key_path(&self) -> Option<PathBuf> {
        if self.key_kind != Some(SshKeyKind::PublicKeyFile) {
            return None;
        }
        let path = self.file_path.as_ref()?;
        let name = path.file_name()?.to_str()?;
        let stem = name.strip_suffix(".pub").filter(|stem| !stem.is_empty())?;
        // A certificate file sits beside the private key it
        // certifies: `id_ed25519-cert.pub` → `id_ed25519`.
        let stem = stem
            .strip_suffix("-cert")
            .filter(|stem| !stem.is_empty())
            .unwrap_or(stem);
        Some(path.with_file_name(stem))
    }

    /// Every variable a passthrough may expose for this
    /// credential, with origins: the username variable
    /// first when the form carries one, then the source
    /// variable, then the agent socket variable when
    /// signing depends on the agent. Never a losing form's
    /// or a shadowed scope's variable. A variable whose
    /// origin is [`CredentialVarOrigin::Dotenv`] is not in
    /// the process environment: the passthrough
    /// materializes it from the `.env` value, it does not
    /// forward it from the environment. Expose this set
    /// only from a live resolution: on a read-back
    /// descriptor it names whatever the stored form
    /// claimed, which is untrusted — re-resolve first (see
    /// the type doc). For a public-key file the agent
    /// socket variable is included whether or not the
    /// companion private file exists — a safe superset,
    /// since the descriptor does not probe the companion.
    pub fn passthrough_vars(&self) -> Vec<CredentialSourceVar> {
        let mut vars: Vec<CredentialSourceVar> = self.username_var.iter().cloned().collect();
        vars.push(self.source_var.clone());
        if let Some(agent_var) = self.agent_socket_var() {
            vars.push(CredentialSourceVar::new(
                agent_var.to_string(),
                CredentialVarOrigin::ProcessEnv,
            ));
        }
        vars
    }

    /// The names of [`Self::passthrough_vars`]: the exact
    /// set a passthrough may expose, never a losing form's
    /// or a shadowed scope's variable. Live resolution
    /// only, like [`Self::passthrough_vars`].
    pub fn source_vars(&self) -> Vec<&str> {
        let mut vars: Vec<&str> = self.username_var().into_iter().collect();
        vars.push(self.source_var());
        if let Some(agent_var) = self.agent_socket_var() {
            vars.push(agent_var);
        }
        vars
    }

    /// Validate a read-back descriptor's shape: the fields
    /// must be consistent with this form and scope, the
    /// combination a resolver produces. This rejects
    /// inconsistent forgeries only — a consistent forgery
    /// (another alias's variables, an arbitrary absolute
    /// file path) is indistinguishable from a genuine
    /// descriptor, so read-back stays untrusted for
    /// passthrough and mount (see the type doc).
    fn validate(&self) -> Result<(), String> {
        if self.version != RESOLVED_CREDENTIAL_VERSION {
            return Err(format!(
                "unsupported resolved-credential descriptor version {}",
                self.version
            ));
        }
        if let CredentialScope::Alias(alias) = &self.effective_scope
            && (alias.is_empty()
                || !alias.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                || alias.eq_ignore_ascii_case("file"))
        {
            return Err(format!("invalid credential scope alias {alias:?}"));
        }
        let suffix = self.effective_scope.var_suffix();
        let named = |base: &str| format!("{base}{suffix}");
        // The shape a resolver produces for this form: the
        // expected username var, the allowed source vars
        // with whether each is file-backed, and the allowed
        // key kinds.
        struct Shape {
            username: Option<String>,
            sources: Vec<(String, bool)>,
            key_kinds: &'static [Option<SshKeyKind>],
        }
        let shape = match self.winning_form {
            CredentialForm::ObsSignature => Shape {
                username: Some(named(OBS_USERNAME_VAR)),
                sources: vec![(named(OBS_SSH_KEY_VAR), false)],
                key_kinds: &[
                    Some(SshKeyKind::PrivateKeyFile),
                    Some(SshKeyKind::PublicKeyFile),
                    Some(SshKeyKind::AgentFingerprint),
                ],
            },
            CredentialForm::ObsBearer => Shape {
                username: None,
                sources: vec![
                    (named(OBS_APIKEY_VAR), false),
                    (named(OBS_APIKEY_FILE_VAR), true),
                ],
                key_kinds: &[None],
            },
            CredentialForm::ObsBasic => Shape {
                username: Some(named(OBS_USERNAME_VAR)),
                sources: vec![
                    (named(OBS_PASSWORD_VAR), false),
                    (named(OBS_PASSWORD_FILE_VAR), true),
                ],
                key_kinds: &[None],
            },
            CredentialForm::GiteaBearer => Shape {
                username: None,
                sources: vec![
                    (named(GITEA_TOKEN_VAR), false),
                    (named(GITEA_TOKEN_FILE_VAR), true),
                ],
                key_kinds: &[None],
            },
            CredentialForm::GiteaSshKey => Shape {
                username: None,
                sources: vec![(named(GITEA_SSH_KEY_VAR), false)],
                key_kinds: &[Some(SshKeyKind::PrivateKeyFile)],
            },
            CredentialForm::ScmToken => {
                if !self.effective_scope.is_plain() {
                    return Err("the SCM token has no alias scope".to_string());
                }
                Shape {
                    username: None,
                    sources: vec![
                        (SCM_TOKEN_VAR.to_string(), false),
                        (SCM_TOKEN_FILE_VAR.to_string(), true),
                    ],
                    key_kinds: &[None],
                }
            }
        };
        if self.username_var() != shape.username.as_deref() {
            return Err(format!(
                "username variable {:?} does not match form {} in this scope",
                self.username_var(),
                self.winning_form.as_str()
            ));
        }
        let Some((_, file_backed)) = shape
            .sources
            .iter()
            .find(|(name, _)| name == self.source_var())
        else {
            return Err(format!(
                "source variable {:?} does not match form {} in this scope",
                self.source_var(),
                self.winning_form.as_str()
            ));
        };
        if !shape.key_kinds.contains(&self.key_kind) {
            return Err(format!(
                "key kind {:?} does not match form {}",
                self.key_kind.map(|kind| kind.as_str()),
                self.winning_form.as_str()
            ));
        }
        // The file/fingerprint shape each form produces: a
        // `_FILE` source and a key file carry a path, a
        // value source carries none, and only an agent
        // fingerprint carries a fingerprint (and no file).
        let (want_file, want_fingerprint) = match self.key_kind {
            Some(SshKeyKind::AgentFingerprint) => (false, true),
            Some(_) => (true, false),
            None => (*file_backed, false),
        };
        if self.file_path.is_some() != want_file {
            return Err(format!(
                "file path presence does not match form {} source {:?}",
                self.winning_form.as_str(),
                self.source_var()
            ));
        }
        if self.key_fingerprint.is_some() != want_fingerprint {
            return Err(format!(
                "key fingerprint presence does not match form {}",
                self.winning_form.as_str()
            ));
        }
        if let Some(fingerprint) = &self.key_fingerprint
            && !is_sha256_fingerprint(fingerprint)
        {
            return Err("key fingerprint is not a SHA256: fingerprint".to_string());
        }
        if let Some(path) = &self.file_path
            && (path.as_os_str().is_empty() || !path.is_absolute())
        {
            // Only absoluteness is shape-checked: control
            // characters and non-UTF-8 bytes are legal in a
            // file name and a resolver can produce such a
            // path, so read-back must not refuse the shape
            // (a format that cannot carry a non-UTF-8 path
            // fails at serialization time instead). Shape
            // validation is not authorization either way
            // (see the type doc).
            return Err(format!(
                "descriptor file path {path:?} is not an absolute path"
            ));
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for ResolvedCredential {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Shadow {
            version: u32,
            effective_scope: CredentialScope,
            winning_form: CredentialForm,
            source_var: CredentialSourceVar,
            username_var: Option<CredentialSourceVar>,
            file_path: Option<PathBuf>,
            key_fingerprint: Option<String>,
            key_kind: Option<SshKeyKind>,
        }
        let shadow = Shadow::deserialize(deserializer)?;
        let descriptor = ResolvedCredential {
            version: shadow.version,
            effective_scope: shadow.effective_scope,
            winning_form: shadow.winning_form,
            source_var: shadow.source_var,
            username_var: shadow.username_var,
            file_path: shadow.file_path,
            key_fingerprint: shadow.key_fingerprint,
            key_kind: shadow.key_kind,
        };
        descriptor.validate().map_err(serde::de::Error::custom)?;
        Ok(descriptor)
    }
}

/// Absolutize `path` against the current directory without
/// touching the filesystem (no symlink resolution: the
/// described file is the configured one, not its target).
/// A path that cannot be absolutized — the working
/// directory is gone — is kept as configured; a relative
/// credential file in a deleted directory fails to read
/// before it is ever described, so this is a fallback, not
/// a spelling a descriptor normally carries.
fn absolutize(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// One resolution's credential and its descriptor, paired
/// internally so the two cannot diverge: the descriptor is
/// built where the winning form is selected, in the same
/// pass that validates the secret. `None` is the
/// nothing-configured sentinel beside
/// [`Credentials::None`], judged by the strict and optional
/// wrappers; it never reaches a caller.
type ResolvedPair = (Credentials, Option<ResolvedCredential>);

/// The nothing-configured sentinel pair.
fn no_credential() -> ResolvedPair {
    (Credentials::None, None)
}

/// Judge a paired resolution strictly: the credential and
/// its descriptor, or the caller's `MissingCredentials`
/// refusal when nothing is configured.
fn strict_resolved(
    pair: ResolvedPair,
    missing: GeectlError,
) -> Result<(Credentials, ResolvedCredential), GeectlError> {
    match pair {
        (Credentials::None, None) => Err(missing),
        (credentials, Some(descriptor)) => Ok((credentials, descriptor)),
        _ => unreachable!("a resolved credential always carries its descriptor"),
    }
}

/// Judge a paired resolution optionally: the descriptor, or
/// `None` when nothing is configured at all.
fn optional_descriptor(pair: ResolvedPair) -> Option<ResolvedCredential> {
    pair.1
}

/// Judge a paired resolution optionally, keeping both
/// halves: `None` when nothing is configured at all.
fn optional_resolved(pair: ResolvedPair) -> Option<(Credentials, ResolvedCredential)> {
    match pair {
        (Credentials::None, None) => None,
        (credentials, Some(descriptor)) => Some((credentials, descriptor)),
        _ => unreachable!("a resolved credential always carries its descriptor"),
    }
}

/// Supplies credentials to the HTTP client. Implementations read from
/// environment variables or mounted secret files only — never from a
/// config file, never from a prompt, never from `/dev/tty`.
pub trait AuthProvider: Send + Sync {
    fn credentials(&self) -> Result<Credentials, GeectlError>;
}

/// No credentials configured.
pub struct NoAuth;

impl AuthProvider for NoAuth {
    fn credentials(&self) -> Result<Credentials, GeectlError> {
        Ok(Credentials::None)
    }
}

/// True when the value carries a control character (or DEL). One in a
/// credential would corrupt the Authorization header or let a second
/// header be smuggled in, so any credential carrying one is rejected.
fn has_control_chars(value: &str) -> bool {
    value.chars().any(|c| c.is_control())
}

/// Validate a Bearer token. Trailing CR/LF is trimmed (a pasted token
/// with a trailing newline must not corrupt auth); any control character
/// anywhere else is rejected. Only CR/LF is stripped: a trailing space
/// is legitimate token content, and stripping all whitespace would
/// corrupt a token that ends in one (and empty a whitespace-only
/// token). The token itself is never included in the error — it is a
/// secret.
pub fn validate_bearer_token(token: &str) -> Result<SecretValue, GeectlError> {
    let token = token.trim_end_matches(['\r', '\n']);
    if token.trim().is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "bearer token is empty or whitespace-only",
        ));
    }
    if has_control_chars(token) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "bearer token contains control characters",
        ));
    }
    Ok(SecretValue(token.to_string()))
}

/// Validate an SCM personal access token: surrounding whitespace is
/// trimmed (a paste artifact, not part of the token); what remains
/// must be non-empty and free of control characters.
fn validate_scm_token(token: &str) -> Result<SecretValue, GeectlError> {
    let token = token.trim();
    if token.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "SCM token is empty or whitespace-only",
        ));
    }
    if has_control_chars(token) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "SCM token contains control characters",
        ));
    }
    Ok(SecretValue(token.to_string()))
}

/// Validate a Basic username: non-empty, no control characters, no
/// `:` — RFC 7617 reserves the colon as the separator between user-id
/// and password, so one in the username would corrupt the credential.
/// Trailing CR/LF is trimmed (a paste artifact, not part of the
/// credential); a trailing space is legitimate content and is kept.
fn validate_basic_username(username: &str) -> Result<String, GeectlError> {
    let username = username.trim_end_matches(['\r', '\n']);
    if username.trim().is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "basic auth username is empty or whitespace-only",
        ));
    }
    if has_control_chars(username) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "basic auth username contains control characters",
        ));
    }
    if username.contains(':') {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "basic auth username must not contain ':'",
        ));
    }
    Ok(username.to_string())
}

/// Validate a Basic password: non-empty, no control characters.
/// Trailing CR/LF is trimmed; a trailing space is legitimate content
/// and is kept. An empty (or whitespace-only) password is never a real
/// credential: fail fast here instead of sending "user:" and getting a
/// 401 at the first request.
fn validate_basic_password(password: &str) -> Result<SecretValue, GeectlError> {
    let password = password.trim_end_matches(['\r', '\n']);
    if password.trim().is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "basic auth password is empty or whitespace-only",
        ));
    }
    if has_control_chars(password) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "basic auth password contains control characters",
        ));
    }
    Ok(SecretValue(password.to_string()))
}

/// Validate Basic credentials (username + password). The two fields
/// are validated separately so a failure names the field that failed;
/// see the per-field validators.
pub fn validate_basic(
    username: &str,
    password: &str,
) -> Result<(String, SecretValue), GeectlError> {
    Ok((
        validate_basic_username(username)?,
        validate_basic_password(password)?,
    ))
}

/// Validate a Signature-auth username: the login travels as the
/// quoted `keyId` auth-param, so a quote or backslash in it would
/// break the header's quoting — rejected, never escaped into a
/// form the server may not unescape. Non-ASCII is rejected too:
/// the header value cannot carry it, and failing here names the
/// variable instead of dying at send time. A colon is rejected:
/// no OBS login carries one, and `home:<user>` would read it as
/// the project separator, mapping the name onto a subproject of
/// another user's home.
pub(crate) fn validate_signature_username(username: &str) -> Result<String, GeectlError> {
    let username = username.trim_end_matches(['\r', '\n']);
    if username.trim().is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "signature auth username is empty or whitespace-only",
        ));
    }
    if has_control_chars(username) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "signature auth username contains control characters",
        ));
    }
    if username.contains('"') || username.contains('\\') {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "signature auth username must not contain a quote or backslash",
        ));
    }
    if username.contains(':') {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "signature auth username must not contain ':'",
        ));
    }
    if !username.is_ascii() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "signature auth username must be ASCII",
        ));
    }
    Ok(username.to_string())
}

/// Environment variable holding the OBS username (SSH Signature
/// auth, preferred, or Basic auth as a fallback).
pub const OBS_USERNAME_VAR: &str = "GEECTL_OBS_USERNAME";
/// Environment variable holding the OBS password (Basic auth, a
/// fallback only). Set exactly one of this and
/// [`OBS_PASSWORD_FILE_VAR`], and neither beside
/// [`OBS_SSH_KEY_VAR`]: a password beside an SSH key in one scope
/// is refused.
pub const OBS_PASSWORD_VAR: &str = "GEECTL_OBS_PASSWORD";
/// Environment variable holding the path to a file whose whole content
/// is the OBS password. Set exactly one of this and
/// [`OBS_PASSWORD_VAR`].
pub const OBS_PASSWORD_FILE_VAR: &str = "GEECTL_OBS_PASSWORD_FILE";
/// Environment variable holding the OBS API token (Bearer). Set
/// exactly one of this and [`OBS_APIKEY_FILE_VAR`].
pub const OBS_APIKEY_VAR: &str = "GEECTL_OBS_APIKEY";
/// Environment variable holding the path to a file whose whole content
/// is the OBS API token. Set exactly one of this and
/// [`OBS_APIKEY_VAR`].
pub const OBS_APIKEY_FILE_VAR: &str = "GEECTL_OBS_APIKEY_FILE";
/// Environment variable holding the OBS SSH key for Signature
/// auth, the preferred OBS credential: a key file path (private
/// key, or public key whose private half an agent holds) or a
/// `SHA256:` fingerprint naming an agent-held key. Needs
/// [`OBS_USERNAME_VAR`] beside it. For api.opensuse.org the
/// public key registers in SUSE ID (id.suse.com, Settings →
/// Credentials → Keys), not on the OBS profile. A password
/// source beside it in one scope is refused.
pub const OBS_SSH_KEY_VAR: &str = "GEECTL_OBS_SSH_KEY";
/// The credential-source hint appended to errors that need OBS credentials.
pub const OBS_CREDENTIALS_HINT: &str = "(GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY (SSH Signature, preferred; for api.opensuse.org register the public key in SUSE ID at id.suse.com, Settings \u{2192} Credentials \u{2192} Keys, not on the OBS profile); or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE] (Basic, fallback only); GEECTL_OBS_APIKEY[_FILE] (Bearer, only on instances supporting it \u{2014} api.opensuse.org rejects Bearer, OBS tokens are trigger-scoped only))";
/// The warning `config show` carries when the resolved OBS
/// credential is Basic: Basic is a fallback only, and the SSH
/// form is preferred.
pub const OBS_BASIC_FALLBACK_WARNING: &str = "Basic auth is a fallback only; prefer SSH Signature auth (GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY; for api.opensuse.org register the public key in SUSE ID at id.suse.com, Settings \u{2192} Credentials \u{2192} Keys, not on the OBS profile) and unset the password";
/// The Basic-fallback warning for one credential scope: the
/// plain variables, or the named alias's variables when the
/// Basic credential resolved from that alias (`--instance`, or
/// the alias matching the configured URL) — the warning names
/// the variables that scope actually reads, never the plain
/// names for an alias scope.
pub fn obs_basic_fallback_warning(instance: Option<&str>) -> String {
    match instance {
        None => OBS_BASIC_FALLBACK_WARNING.to_string(),
        Some(alias) => {
            let (login_var, basic_var, basic_file_var, _, _, ssh_key_var) = obs_alias_vars(alias);
            format!(
                "Basic auth is a fallback only; prefer SSH Signature auth ({login_var} + {ssh_key_var}; for api.opensuse.org register the public key in SUSE ID at id.suse.com, Settings \u{2192} Credentials \u{2192} Keys, not on the OBS profile) and unset the password ({basic_var} or {basic_file_var})"
            )
        }
    }
}
/// The guidance appended to a refusal that needs an OBS
/// username while a Bearer token is the resolved credential:
/// SSH Signature outranks the API key, so switching to it
/// needs no unset; Bearer outranks Basic, so the Basic
/// fallback does. Every such diagnostic renders this one
/// hint, so the ordering cannot diverge between paths.
pub const OBS_BEARER_USERNAME_GUIDANCE: &str = "set a username + SSH key (GEECTL_OBS_USERNAME + GEECTL_OBS_SSH_KEY, or the _<ALIAS>-suffixed forms for an instance alias, preferred; SSH outranks the API key, so it need not be unset first; for api.opensuse.org register the public key in SUSE ID at id.suse.com), or unset the OBS API key first (GEECTL_OBS_APIKEY or its _<ALIAS> form) and use a username/password pair as a Basic fallback only (GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD or GEECTL_OBS_PASSWORD_FILE, or the _<ALIAS> forms; Bearer outranks Basic)";
/// Environment variable holding the Gitea API token (Bearer). Set
/// exactly one of this and [`GITEA_TOKEN_FILE_VAR`].
pub const GITEA_TOKEN_VAR: &str = "GEECTL_GITEA_TOKEN";
/// Environment variable holding the path to a file whose whole content
/// is the Gitea API token. Set exactly one of this and
/// [`GITEA_TOKEN_VAR`].
pub const GITEA_TOKEN_FILE_VAR: &str = "GEECTL_GITEA_TOKEN_FILE";
/// Environment variable holding the SCM personal access token for
/// `remote create-token --operation workflow`. Set exactly one of
/// this and [`SCM_TOKEN_FILE_VAR`].
pub const SCM_TOKEN_VAR: &str = "GEECTL_SCM_TOKEN";
/// Environment variable holding the path to a file whose whole
/// content is the SCM personal access token. Set exactly one of
/// this and [`SCM_TOKEN_VAR`].
pub const SCM_TOKEN_FILE_VAR: &str = "GEECTL_SCM_TOKEN_FILE";
/// Environment variable holding the path to the Gitea SSH private key,
/// for git operations.
pub const GITEA_SSH_KEY_VAR: &str = "GEECTL_GITEA_SSH_KEY";

/// Lookup for one environment variable. Production passes a closure
/// over `crate::env::var`; tests pass a closure over a fixed map, so
/// resolution is hermetic: no process-global env mutation and no
/// parallel-test interference.
pub type VarLookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Reader for one secret file. Production passes
/// `std::fs::read_to_string`; tests pass a closure over a fixed map.
pub type FileReader<'a> = &'a dyn Fn(&Path) -> std::io::Result<String>;

/// Open a secret file once and return its unix mode (or `None`
/// where the platform has no unix modes) together with its contents.
/// Production passes [`open_secret_file_production`]; tests pass a
/// closure returning a fixed mode and contents, so the permission
/// check is exercised without touching the filesystem.
///
/// One opener, not a separate mode lookup plus a reader: the mode
/// and the content come from the same open file, so the type and
/// permission checks and the read cannot be separated by a path
/// swap in between.
pub type SecretFileOpener<'a> = &'a dyn Fn(&Path) -> std::io::Result<(Option<u32>, String)>;

/// Re-attribute a credential validation failure to the configuration
/// that supplied it. The value came from config (an env var or a
/// file), so the kind is `ConfigError`, and the message names the
/// source — never the value.
fn config_error(source: &str, err: GeectlError) -> GeectlError {
    GeectlError::new(ErrorKind::ConfigError, format!("{source}: {}", err.context))
}

/// The largest secret file accepted (64 KiB). A password or token
/// is a few dozen bytes; anything larger is a misconfiguration (a
/// whole keyring dumped into the file, say), not a secret.
pub const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;

/// Open `path` for reading without blocking on unix: a FIFO at the
/// path has no writer, so a plain open would block until one arrives;
/// `O_NONBLOCK` makes the open return at once, and the caller then
/// refuses non-regular files before reading. For a regular file the
/// flag is a no-op for reads. On non-unix this is a plain open.
pub(crate) fn open_file_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
    }
    #[cfg(not(unix))]
    {
        std::fs::File::open(path)
    }
}

/// Open `path` as a directory without blocking: `O_DIRECTORY` makes
/// the open itself refuse anything that is not a directory, so a
/// device at the path never runs its open handler and a FIFO never
/// blocks the open — the type is settled by the open, not by a
/// metadata check afterwards. Unix-only: the only caller opens the
/// snapshot root under `#[cfg(unix)]`; the Windows directory
/// identity goes through `windows_path_information` instead.
#[cfg(unix)]
pub(crate) fn open_dir_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_DIRECTORY)
        .open(path)
}

/// The identity of the file or directory at `path` on Windows:
/// volume serial number, file index, and link count from
/// `GetFileInformationByHandle`. std exposes those only behind
/// the unstable `windows_by_handle` feature and the crate forbids
/// `unsafe`, so the safe `winapi-util` wrapper is the route — a
/// real identity, where the stable std metadata offers only
/// timestamps. `FILE_FLAG_BACKUP_SEMANTICS` is what lets the open
/// name a directory at all; it is harmless for a regular file.
/// The open asks for `FILE_READ_ATTRIBUTES` only, so a write-only
/// destination or a directory without list permission still
/// identifies. The open follows symlinks, like the metadata
/// checks the callers pair it with.
#[cfg(windows)]
pub(crate) fn windows_path_information(
    path: &Path,
) -> std::io::Result<winapi_util::file::Information> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_READ_ATTRIBUTES (0x80), FILE_FLAG_BACKUP_SEMANTICS
    // (0x02000000).
    let file = std::fs::OpenOptions::new()
        .access_mode(0x80)
        .custom_flags(0x0200_0000)
        .open(path)?;
    winapi_util::file::information(&file)
}

/// Like [`windows_path_information`], but the open names the
/// reparse point itself (`FILE_FLAG_OPEN_REPARSE_POINT`), so a
/// symlink identifies as the link, not its target — the
/// identity a rename moves. A dangling link still opens.
#[cfg(windows)]
pub(crate) fn windows_link_information(
    path: &Path,
) -> std::io::Result<winapi_util::file::Information> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_READ_ATTRIBUTES (0x80), FILE_FLAG_BACKUP_SEMANTICS
    // (0x02000000), FILE_FLAG_OPEN_REPARSE_POINT (0x00200000).
    let file = std::fs::OpenOptions::new()
        .access_mode(0x80)
        .custom_flags(0x0200_0000 | 0x0020_0000)
        .open(path)?;
    winapi_util::file::information(&file)
}

/// Open `path` for the guarded bounded read: non-blocking on unix
/// like [`open_file_nonblocking`], but without following a symlink
/// — `O_NOFOLLOW` on unix, `FILE_FLAG_OPEN_REPARSE_POINT` on
/// Windows — so the open itself refuses a link instead of opening
/// its target first. Other platforms open plainly, and the type
/// check in `read_bounded_file_opened` refuses a link where the
/// platform reports one. Plain config reads keep the shared opener: a
/// user config file is legitimately a symlink.
pub(crate) fn open_file_nofollow_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT (0x00200000): open the link
        // itself, not its target; the type check in
        // `read_bounded_file_opened` refuses it.
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x0020_0000)
            .open(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        // No no-follow open on this platform: the plain open
        // stands, and the type check in `read_bounded_file_opened`
        // still refuses a link where the platform reports one.
        std::fs::File::open(path)
    }
}

/// Map a failed no-follow open of a symlink to an input refusal:
/// the kernel reports `ELOOP` for a link, and the callers pin
/// `InvalidInput` for a refused link.
#[cfg(unix)]
fn symlink_open_error(e: std::io::Error) -> std::io::Error {
    if e.raw_os_error() == Some(libc::ELOOP) {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path is a symlink")
    } else {
        e
    }
}

/// Whether `path` names a directory, from its own type
/// without opening it: a stat, so a FIFO at the path cannot block
/// the check. A vanished path reads as not-a-directory and the
/// caller's original error stands.
fn path_is_directory(path: &Path) -> bool {
    std::fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
}

/// Read a file in production, bounded and symlink-safe: the open
/// is non-blocking on unix, so a FIFO at the path cannot block the
/// open, and it does not follow a symlink — the open itself
/// refuses a link on unix, and on Windows it returns the link,
/// which the type check below refuses. The file the open returns
/// is the file the checks apply to — its fstat identity must match
/// the path's lstat identity (dev, ino) on unix, so a path swapped
/// after the open is refused rather than silently read — and a
/// non-regular file (a device, a pipe, a directory) is refused
/// before any read, so reading it can neither block nor return
/// unbounded data. The size check is enforced while reading
/// (`take(max_bytes + 1)`), so a file that grows between the open
/// and the read is still capped; a file over the cap fails instead
/// of truncating silently. The cap arithmetic is checked: a
/// `max_bytes` too large to add one to is refused instead of
/// wrapping to an empty read. A file that vanishes between the
/// directory listing and the open fails with `NotFound`: the caller
/// decides what a missing file means — nothing here reads as an
/// empty file. A dangling symlink is a broken link, not a missing
/// file, so it is refused as invalid input. The mode is the opened
/// file's unix mode (`None` off unix); the bytes are returned
/// undecoded, so the caller decodes them.
pub fn read_bounded_file_production(
    path: &Path,
    max_bytes: usize,
) -> std::io::Result<(Option<u32>, Vec<u8>)> {
    // Non-blocking on unix, so a FIFO at the path cannot block the
    // open; the regular-file check below refuses it before any read.
    let file = match open_file_nofollow_nonblocking(path) {
        Ok(file) => file,
        Err(e) => {
            // A directory is never a readable content file: on
            // Windows the open itself fails with access denied
            // before the non-regular check below can run, so a
            // directory named `*.spec` would surface as a
            // permission error instead of an input refusal. Name
            // it here, from the path's own type (a stat, not an
            // open, so it cannot block), and the callers classify
            // it correctly.
            if path_is_directory(path) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "path is a directory",
                ));
            }
            #[cfg(unix)]
            return Err(symlink_open_error(e));
            #[cfg(not(unix))]
            return Err(e);
        }
    };
    let meta = file.metadata()?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::MetadataExt;
        let link = std::fs::symlink_metadata(path)?;
        if (link.dev(), link.ino()) != (meta.dev(), meta.ino()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path does not name the file that was opened (symlink or swapped path)",
            ));
        }
        Some(meta.mode())
    };
    #[cfg(not(unix))]
    let mode = None;
    read_bounded_file_opened(file, meta, mode, max_bytes)
}

/// Read an already-open file, bounded: the opened file's own
/// checks — it must be a regular file and not a symlink — then the
/// capped read. The symlink check is what refuses a link opened
/// with `FILE_FLAG_OPEN_REPARSE_POINT` on Windows; on unix the
/// no-follow open already refused it.
fn read_bounded_file_opened(
    file: std::fs::File,
    meta: std::fs::Metadata,
    mode: Option<u32>,
    max_bytes: usize,
) -> std::io::Result<(Option<u32>, Vec<u8>)> {
    use std::io::Read;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path is a symlink",
        ));
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let limit = max_bytes.checked_add(1).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "max_bytes too large to bound safely",
        )
    })?;
    let mut contents = Vec::new();
    file.take(limit as u64).read_to_end(&mut contents)?;
    if contents.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("file exceeds {max_bytes} bytes"),
        ));
    }
    Ok((mode, contents))
}

/// Read a file from a directory already opened as a handle, bound
/// to that directory: on Linux the entry is opened through
/// `/proc/self/fd/<dirfd>/<name>`, so the kernel resolves the name
/// against the opened directory itself — replacing the enclosing
/// directory between the listing and the read cannot redirect the
/// read to a different file than the one listed. Other platforms
/// have no handle-relative open in safe code (the crate forbids
/// `unsafe`, so `openat` is unavailable) and open by path instead
/// (see [`read_bounded_file_production`]): the no-follow open and
/// the type check still refuse links there.
#[cfg(target_os = "linux")]
pub(crate) fn read_bounded_file_at(
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    max_bytes: usize,
) -> std::io::Result<(Option<u32>, Vec<u8>)> {
    use std::os::unix::io::AsRawFd;
    let path = std::path::PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name);
    let file = match open_file_nofollow_nonblocking(&path) {
        Ok(file) => file,
        Err(e) => return Err(symlink_open_error(e)),
    };
    let meta = file.metadata()?;
    let mode = {
        use std::os::unix::fs::MetadataExt;
        Some(meta.mode())
    };
    read_bounded_file_opened(file, meta, mode, max_bytes)
}

/// Open a secret file in production and return its unix mode
/// together with its contents: the bounded, symlink-safe read
/// ([`read_bounded_file_production`]) at [`MAX_SECRET_FILE_BYTES`],
/// with the bytes decoded as strict UTF-8.
pub fn open_secret_file_production(path: &Path) -> std::io::Result<(Option<u32>, String)> {
    let (mode, contents) = read_bounded_file_production(path, MAX_SECRET_FILE_BYTES)?;
    let text = String::from_utf8(contents)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok((mode, text))
}

/// Read a secret file in production: the contents, refused when
/// the file is readable by group or other (unix mode `& 0o077`
/// must be zero) — the same rule as the SSH key in
/// [`resolve_gitea_ssh_key`] and the `.env` file in
/// [`load_dotenv_at`]. A password or token other users can read
/// is a misconfiguration, not a secret, so the refusal names the
/// path, the mode, and the fix, never the content. On non-Unix
/// there is no mode to check (`None`). See
/// [`open_secret_file_production`] for the other guards.
pub fn read_secret_file_production(path: &Path) -> std::io::Result<String> {
    let (mode, content) = open_secret_file_production(path)?;
    if let Some(mode) = mode
        && mode & 0o077 != 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "readable by group or other (mode {:o}); run `chmod 600 {}`",
                mode & 0o777,
                path.display()
            ),
        ));
    }
    Ok(content)
}

/// Read a secret from a file: the whole file is the secret. The caller
/// validates it (`validate_basic` / `validate_bearer_token`), which
/// trims a trailing CR/LF. A failure names the path, never the content.
/// The size cap and regular-file guard live in
/// [`read_secret_file_production`], the production reader; the
/// injected reader exists so tests can supply file contents without
/// touching the filesystem.
fn read_secret_file(path: &Path, read_file: FileReader<'_>) -> Result<String, GeectlError> {
    read_file(path).map_err(|e| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!("cannot read secret file {}: {e}", path.display()),
        )
    })
}

/// One secret read from its source: the value, the variable
/// that supplied it, and the file it lives in when the
/// source is a `_FILE` variable. The descriptor fields come
/// from the same selection that reads the value, so a
/// descriptor can never name a source the resolver did not
/// read.
struct SecretSource {
    value: SecretValue,
    source_var: String,
    file_path: Option<PathBuf>,
}

/// Select and read one secret from its value variable or
/// its file variable: exactly one may be set, both set is a
/// `ConfigError` (the source must be unambiguous), neither
/// set is `None`. The value is not validated here — each
/// form validates its own, naming [`SecretSource::source_var`]
/// on failure.
fn resolve_secret_source(
    value_var: &str,
    file_var: &str,
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<SecretSource>, GeectlError> {
    let value = vars(value_var);
    let file = vars(file_var);
    if value.is_some() && file.is_some() {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("both {value_var} and {file_var} are set; set exactly one"),
        ));
    }
    if let Some(value) = value {
        return Ok(Some(SecretSource {
            value: SecretValue(value),
            source_var: value_var.to_string(),
            file_path: None,
        }));
    }
    if let Some(file) = file {
        let path = PathBuf::from(&file);
        let value = read_secret_file(&path, read_file)?;
        return Ok(Some(SecretSource {
            value: SecretValue(value),
            source_var: file_var.to_string(),
            file_path: Some(path),
        }));
    }
    Ok(None)
}

/// The refusal for an SSH key and a password source set in one
/// OBS scope: SSH Signature auth is preferred, and a configured
/// password beside it is refused rather than silently preferred,
/// ignored, or fallen back to. The message names the variables
/// to unset, never a value.
fn ssh_and_basic_refusal(ssh_key_var: &str, basic_var: &str, basic_file_var: &str) -> GeectlError {
    GeectlError::new(
        ErrorKind::ConfigError,
        format!(
            "{ssh_key_var} and a password source ({basic_var} or {basic_file_var}) are both set for the same OBS instance: SSH Signature auth is preferred and a configured password is refused beside it — unset {basic_var} and {basic_file_var} to use the SSH key, or unset {ssh_key_var} to use Basic auth as a fallback only"
        ),
    )
}

/// Refuse an SSH key in one scope beside a password source in
/// the other when the matching alias URL is also the default
/// URL: both scopes then name the same instance, so the
/// same-instance refusal applies across scopes too, in both
/// directions. Callers invoke this only for that overlap.
fn refuse_cross_scope_ssh_and_password(
    alias_scope: &ObsScopeVars,
    vars: VarLookup<'_>,
) -> Result<(), GeectlError> {
    let plain = ObsScopeVars::plain();
    // The plain scope names this instance too: its own
    // SSH-key-plus-password pair is refused even when the
    // alias scope would win or is empty, never silently
    // ignored beside the alias credential.
    if vars(&plain.ssh_key_var).is_some()
        && (vars(&plain.basic_var).is_some() || vars(&plain.basic_file_var).is_some())
    {
        return Err(ssh_and_basic_refusal(
            &plain.ssh_key_var,
            &plain.basic_var,
            &plain.basic_file_var,
        ));
    }
    let alias_password =
        vars(&alias_scope.basic_var).is_some() || vars(&alias_scope.basic_file_var).is_some();
    let plain_password = vars(&plain.basic_var).is_some() || vars(&plain.basic_file_var).is_some();
    if vars(&alias_scope.ssh_key_var).is_some() && plain_password {
        return Err(ssh_and_basic_refusal(
            &alias_scope.ssh_key_var,
            &plain.basic_var,
            &plain.basic_file_var,
        ));
    }
    if vars(&plain.ssh_key_var).is_some() && alias_password {
        return Err(ssh_and_basic_refusal(
            &plain.ssh_key_var,
            &alias_scope.basic_var,
            &alias_scope.basic_file_var,
        ));
    }
    Ok(())
}

/// Resolve OBS Basic credentials from the environment.
///
/// Sources (at most one password source):
/// - `GEECTL_OBS_USERNAME` + `GEECTL_OBS_PASSWORD`, or
/// - `GEECTL_OBS_USERNAME` + `GEECTL_OBS_PASSWORD_FILE` (a file whose
///   whole content is the password).
///
/// Basic is a fallback only: a password source beside
/// [`OBS_SSH_KEY_VAR`] is refused, like the operation-level
/// resolution, instead of handing back Basic. An SSH key
/// with no password source is refused too, naming the unset
/// before any password: suggesting a password beside the
/// key would contradict the refusal.
///
/// Returns [`Credentials::None`] when nothing is configured: this
/// is one credential source, not an operation resolution — the
/// operation-level resolvers ([`resolve_obs_for_url`]) refuse a
/// missing credential with `MissingCredentials`, and client
/// construction refuses it the same way.
/// A half-configured pair (a username with
/// no password source, or a password source with no username) is a
/// `ConfigError`: silently dropping half the credential would fail
/// later with a confusing auth error. Both password sources set is a
/// `ConfigError` too: the source must be unambiguous. A malformed
/// value fails here, as `ConfigError` naming the variable, instead of
/// at the first request.
pub fn resolve_obs_basic(
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Credentials, GeectlError> {
    Ok(resolve_obs_basic_with(
        &CredentialScope::Plain,
        OBS_USERNAME_VAR,
        OBS_PASSWORD_VAR,
        OBS_PASSWORD_FILE_VAR,
        OBS_SSH_KEY_VAR,
        vars,
        read_file,
    )?
    .0)
}

/// The descriptor of the plain-scope OBS Basic credential
/// [`resolve_obs_basic`] resolves: `None` when nothing is
/// configured, the same refusals otherwise.
pub fn resolve_obs_basic_descriptor(
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<ResolvedCredential>, GeectlError> {
    Ok(optional_descriptor(resolve_obs_basic_with(
        &CredentialScope::Plain,
        OBS_USERNAME_VAR,
        OBS_PASSWORD_VAR,
        OBS_PASSWORD_FILE_VAR,
        OBS_SSH_KEY_VAR,
        vars,
        read_file,
    )?))
}

/// The plain-scope OBS Basic credential paired with its
/// descriptor, from the one resolution; `None` when nothing
/// is configured, the same refusals otherwise.
pub fn resolve_obs_basic_with_descriptor(
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
    Ok(optional_resolved(resolve_obs_basic_with(
        &CredentialScope::Plain,
        OBS_USERNAME_VAR,
        OBS_PASSWORD_VAR,
        OBS_PASSWORD_FILE_VAR,
        OBS_SSH_KEY_VAR,
        vars,
        read_file,
    )?))
}

/// The same resolution as [`resolve_obs_basic`], but from the named
/// variables: the plain names for the configured instance, the
/// alias names (`GEECTL_OBS_USERNAME_<ALIAS>` and friends) for one
/// other instance. The error messages name the variables actually
/// read, so an alias misconfiguration points at the alias names.
/// `scope` is the effective scope those variables belong to,
/// carried into the descriptor.
fn resolve_obs_basic_with(
    scope: &CredentialScope,
    login_var: &str,
    basic_var: &str,
    basic_file_var: &str,
    ssh_key_var: &str,
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<ResolvedPair, GeectlError> {
    let username = vars(login_var);
    let password = vars(basic_var);
    let password_file = vars(basic_file_var);
    if vars(ssh_key_var).is_some() && (password.is_some() || password_file.is_some()) {
        return Err(ssh_and_basic_refusal(
            ssh_key_var,
            basic_var,
            basic_file_var,
        ));
    }
    if vars(ssh_key_var).is_some() {
        // Basic-only resolution cannot use the SSH key, and
        // suggesting a password beside it would contradict
        // the refusal above: name the unset first.
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "{ssh_key_var} is set but no password source is ({basic_var} or {basic_file_var}): this resolver returns Basic only, and a password beside an SSH key is refused \u{2014} unset {ssh_key_var} before configuring a password to use Basic as a fallback only, or use the SSH key (preferred) through the general resolver"
            ),
        ));
    }
    let password = resolve_secret_source(basic_var, basic_file_var, vars, read_file)?;
    match (username, password) {
        (None, None) => Ok(no_credential()),
        (Some(username), Some(password)) => {
            // Each field names its own source on failure: a bad
            // password must not be attributed to the username
            // variable (or to the file variable when it came from
            // the environment, and vice versa).
            let username =
                validate_basic_username(&username).map_err(|e| config_error(login_var, e))?;
            let descriptor = ResolvedCredential::new(
                scope.clone(),
                CredentialForm::ObsBasic,
                password.source_var.clone(),
                Some(login_var.to_string()),
                password.file_path.clone(),
                None,
                None,
            );
            let password = validate_basic_password(password.value.expose())
                .map_err(|e| config_error(&password.source_var, e))?;
            Ok((Credentials::Basic { username, password }, Some(descriptor)))
        }
        (Some(_), None) => Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "{login_var} is set but no password source is ({basic_var} or {basic_file_var})"
            ),
        )),
        (None, Some(_)) => Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "a password source is set ({basic_var} or {basic_file_var}) but {login_var} is not"
            ),
        )),
    }
}

/// Resolve the OBS API token (Bearer) from the environment.
///
/// Sources (at most one): `GEECTL_OBS_APIKEY`, or
/// `GEECTL_OBS_APIKEY_FILE` (a file whose whole content is the token).
/// Returns [`Credentials::None`] when neither is set: one
/// credential source, not an operation resolution (see
/// [`resolve_obs_basic`]). Both set is a `ConfigError`: the source
/// must be unambiguous. A malformed token fails here, as
/// `ConfigError` naming the variable.
pub fn resolve_obs_bearer(
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Credentials, GeectlError> {
    Ok(resolve_obs_bearer_plain(vars, read_file)?.0)
}

/// The descriptor of the plain-scope OBS Bearer credential
/// [`resolve_obs_bearer`] resolves: `None` when nothing is
/// configured, the same refusals otherwise.
pub fn resolve_obs_bearer_descriptor(
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<ResolvedCredential>, GeectlError> {
    Ok(optional_descriptor(resolve_obs_bearer_plain(
        vars, read_file,
    )?))
}

/// The plain-scope OBS Bearer credential paired with its
/// descriptor, from the one resolution; `None` when nothing
/// is configured, the same refusals otherwise.
pub fn resolve_obs_bearer_with_descriptor(
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
    Ok(optional_resolved(resolve_obs_bearer_plain(
        vars, read_file,
    )?))
}

/// The plain-scope OBS Bearer resolution both
/// [`resolve_obs_bearer`] and its descriptor read.
fn resolve_obs_bearer_plain(
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<ResolvedPair, GeectlError> {
    // Same conflict rule as every other path: an SSH key
    // beside a password source is refused, never silently
    // ignored under a token.
    if vars(OBS_SSH_KEY_VAR).is_some()
        && (vars(OBS_PASSWORD_VAR).is_some() || vars(OBS_PASSWORD_FILE_VAR).is_some())
    {
        return Err(ssh_and_basic_refusal(
            OBS_SSH_KEY_VAR,
            OBS_PASSWORD_VAR,
            OBS_PASSWORD_FILE_VAR,
        ));
    }
    resolve_obs_bearer_with(
        &CredentialScope::Plain,
        OBS_APIKEY_VAR,
        OBS_APIKEY_FILE_VAR,
        vars,
        read_file,
    )
}

/// The same resolution as [`resolve_obs_bearer`], but from the named
/// variables: the plain names for the configured instance, the
/// alias names (`GEECTL_OBS_APIKEY_<ALIAS>` and friends) for one
/// other instance. The error messages name the variables actually
/// read, so an alias misconfiguration points at the alias names.
/// `scope` is the effective scope those variables belong to,
/// carried into the descriptor.
fn resolve_obs_bearer_with(
    scope: &CredentialScope,
    bearer_var: &str,
    bearer_file_var: &str,
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<ResolvedPair, GeectlError> {
    let token = resolve_secret_source(bearer_var, bearer_file_var, vars, read_file)?;
    match token {
        None => Ok(no_credential()),
        Some(token) => {
            // The token names its own source on failure: a bad token
            // must not be attributed to the env variable when it came
            // from the file (or vice versa).
            let descriptor = ResolvedCredential::new(
                scope.clone(),
                CredentialForm::ObsBearer,
                token.source_var.clone(),
                None,
                token.file_path.clone(),
                None,
                None,
            );
            let token = validate_bearer_token(token.value.expose())
                .map_err(|e| config_error(&token.source_var, e))?;
            Ok((Credentials::Bearer { token }, Some(descriptor)))
        }
    }
}

/// Whether `value` is an SSH key fingerprint naming an
/// agent-held key: `SHA256:` plus the unpadded base64 SHA-256
/// of the public key blob, the form `ssh-add -l` prints and
/// osc accepts as its `sshkey` value.
fn is_sha256_fingerprint(value: &str) -> bool {
    let Some(digest) = value.strip_prefix("SHA256:") else {
        return false;
    };
    // 32 bytes base64-encode to 44 characters with one `=`
    // padding character, which the fingerprint form omits.
    digest.len() == 43
        && digest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
}

/// Validate one Signature key file: a regular file holding a
/// PEM private key (mode 0600 or stricter on unix, like the
/// Gitea key — a private key other users can read is a
/// misconfiguration) or an OpenSSH public key line (the
/// private half then lives in an agent, or beside it, and
/// `ssh-keygen` finds it at signing time). Anything else is a
/// `ConfigError` naming the path. The classification is
/// returned beside the key so the descriptor describes
/// which kind won — an unencrypted private file signs
/// alone, a public file needs the agent or the companion
/// private file — instead of leaving a consumer to
/// re-read and re-classify the file.
fn validate_signature_key_file(
    path: &Path,
    open_file: SecretFileOpener<'_>,
) -> Result<(SignatureKey, SshKeyKind), GeectlError> {
    let (mode, content) = open_file(path).map_err(|e| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!("cannot read SSH key {}: {e}", path.display()),
        )
    })?;
    if let Some(mode) = mode
        && mode & 0o170000 != 0o100000
    {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "SSH key {} is not a regular file (mode {:o}); expected a plain file",
                path.display(),
                mode & 0o777
            ),
        ));
    }
    let text = content.trim_start_matches('\u{feff}').trim();
    let is_private = text.starts_with("-----BEGIN ")
        && text.contains("PRIVATE KEY-----")
        && text.contains("-----END ");
    if is_private {
        if let Some(mode) = mode
            && mode & 0o077 != 0
        {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "SSH key {} is readable by group or other (mode {:o}); run `chmod 600 {}`",
                    path.display(),
                    mode & 0o777,
                    path.display()
                ),
            ));
        }
        return Ok((
            SignatureKey::File(path.to_path_buf()),
            SshKeyKind::PrivateKeyFile,
        ));
    }
    // A public key line: `<type> <base64> [comment]`, the
    // authorized_keys form. The type names are the OpenSSH key
    // types; the base64 is checked for shape only — ssh-keygen
    // parses the key itself at signing time.
    let mut fields = text.split_whitespace();
    let key_type = fields.next().unwrap_or("");
    let encoded = fields.next().unwrap_or("");
    let is_public = matches!(
        key_type,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ssh-dss"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
            | "ssh-ed25519-cert-v01@openssh.com"
            | "ssh-rsa-cert-v01@openssh.com"
            | "ecdsa-sha2-nistp256-cert-v01@openssh.com"
            | "ecdsa-sha2-nistp384-cert-v01@openssh.com"
            | "ecdsa-sha2-nistp521-cert-v01@openssh.com"
            | "sk-ssh-ed25519-cert-v01@openssh.com"
            | "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
    ) && !encoded.is_empty()
        && encoded
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='));
    if is_public {
        return Ok((
            SignatureKey::File(path.to_path_buf()),
            SshKeyKind::PublicKeyFile,
        ));
    }
    Err(GeectlError::new(
        ErrorKind::ConfigError,
        format!(
            "SSH key {} is neither a PEM private key nor an OpenSSH public key line",
            path.display()
        ),
    ))
}

/// Resolve OBS Signature credentials from the named variables:
/// the username plus the SSH key (a key file path, or a
/// `SHA256:` fingerprint naming an agent-held key). Returns
/// the nothing-configured sentinel when neither is set. A half-configured
/// pair is a `ConfigError`, like the Basic pair: silently
/// dropping half the credential would fail later with a
/// confusing auth error.
fn resolve_obs_signature_with(
    scope: &CredentialScope,
    login_var: &str,
    ssh_key_var: &str,
    vars: VarLookup<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<ResolvedPair, GeectlError> {
    let username = vars(login_var);
    let ssh_key = vars(ssh_key_var);
    match (username, ssh_key) {
        (None, None) => Ok(no_credential()),
        (Some(username), Some(ssh_key)) => {
            let username =
                validate_signature_username(&username).map_err(|e| config_error(login_var, e))?;
            let (key, key_kind) = if is_sha256_fingerprint(ssh_key.trim()) {
                (
                    SignatureKey::Fingerprint(ssh_key.trim().to_string()),
                    SshKeyKind::AgentFingerprint,
                )
            } else if ssh_key.trim().starts_with("SHA256:") {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{ssh_key_var} is not a valid SHA256: fingerprint (expected SHA256: plus 43 unpadded base64 characters, as ssh-add -l prints); set it to that or to an SSH key file path"
                    ),
                ));
            } else if ssh_key.trim().is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{ssh_key_var} is empty; set it to an SSH key file path or a SHA256: fingerprint"
                    ),
                ));
            } else {
                validate_signature_key_file(Path::new(ssh_key.trim()), open_file)
                    .map_err(|e| config_error(ssh_key_var, e))?
            };
            let (file_path, key_fingerprint) = match &key {
                SignatureKey::File(path) => (Some(path.clone()), None),
                SignatureKey::Fingerprint(fingerprint) => (None, Some(fingerprint.clone())),
            };
            let descriptor = ResolvedCredential::new(
                scope.clone(),
                CredentialForm::ObsSignature,
                ssh_key_var.to_string(),
                Some(login_var.to_string()),
                file_path,
                key_fingerprint,
                Some(key_kind),
            );
            Ok((Credentials::Signature { username, key }, Some(descriptor)))
        }
        (Some(_), None) => Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("{login_var} is set but {ssh_key_var} is not"),
        )),
        (None, Some(_)) => Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("{ssh_key_var} is set but {login_var} is not"),
        )),
    }
}

/// Split an API base URL into (scheme, host, explicit port): the
/// scheme and host lowercased, the port the explicit one when the URL
/// carries one. `http` and `https` only; a missing scheme, a missing
/// host, userinfo (`@` in the authority — a credential in the URL),
/// a backslash in the authority, a tab, newline, or carriage
/// return in the scheme or the authority, a leading/trailing control
/// character or space in the authority, a query or fragment after the
/// authority, and a malformed port are `InvalidInput`. The URL itself is never
/// echoed in the error: it could carry userinfo. IPv6 hosts
/// arrive without their brackets.
pub(crate) fn split_api_url(url: &str) -> Result<(String, String, Option<u16>), GeectlError> {
    // The URL itself is never echoed: it could carry userinfo
    // (`ftp://user:secret@host` fails the scheme check before
    // the `@` check), and an error must never carry a credential.
    let invalid =
        |what: &str| GeectlError::new(ErrorKind::InvalidInput, format!("invalid API URL: {what}"));
    // Validate the raw syntax before the library normalizes it:
    // the `url` crate repairs `https:///host` (empty authority read
    // as the host) and `https://host:` (empty port read as the
    // default), which the old split refused; a missing `://`
    // (`https:host`) fails here too, as before.
    // The scheme is checked on the raw input, before parsing: the
    // `url` crate strips tab, newline, and carriage return anywhere,
    // so `ht\ttps://example.org` would otherwise parse with scheme
    // `https` and compare equal to `https://example.org` in the
    // credential comparison — the same normalization gap as the
    // backslash and the authority checks below. Case-insensitive:
    // `HTTPS://` names the same instance as `https://`.
    let Some((raw_scheme, rest)) = url.split_once("://") else {
        return Err(invalid("expected scheme://host"));
    };
    if !raw_scheme.eq_ignore_ascii_case("http") && !raw_scheme.eq_ignore_ascii_case("https") {
        return Err(invalid("scheme must be http or https"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(invalid("must have a host"));
    }
    if authority.ends_with(':') {
        return Err(invalid("invalid port"));
    }
    // A backslash in the authority is a slash to the `url` crate
    // (WHATWG normalization for special schemes), so
    // https://example.org\other would read as host example.org
    // and compare equal to https://example.org in the credential
    // comparison — while the raw input names a different authority.
    // Reject it here, on the raw input, before any normalization:
    // the lenient split below only runs after this check, so it is
    // covered too.
    if authority.contains('\\') {
        return Err(invalid("must not contain a backslash"));
    }
    // Tab, newline, and carriage return are removed anywhere by
    // the `url` crate, and leading/trailing C0 controls and spaces
    // are trimmed, so https://exa\tmple.org would read as host
    // example.org and compare equal to https://example.org in the
    // credential comparison — the same normalization gap as the
    // backslash above. Reject them here, on the raw input, before
    // any normalization. Only tab/LF/CR are removed anywhere, so
    // a control character elsewhere in the authority (the lenient
    // \u{1} case) still splits below.
    if authority.contains(['\t', '\n', '\r'])
        || authority.bytes().next().is_some_and(|b| b <= b' ')
        || authority.bytes().last().is_some_and(|b| b <= b' ')
    {
        return Err(invalid(
            "must not contain a tab, newline, carriage return, or leading/trailing control character or space",
        ));
    }
    // The `url` crate owns every URL it can represent. The one
    // class it cannot is a host carrying a control character (for
    // example `http://127.0.0.1\u{1}x:3000`): the domain parser
    // rejects it, but the credential-guidance flow must still
    // round-trip such a URL into its TOML example instead of failing
    // at read time, so those inputs take the lenient split below.
    // A `"` in the host parses fine and stays on the strict path.
    let Ok(parsed) = url::Url::parse(url) else {
        // The lenient split exists for exactly one class the `url`
        // crate cannot represent: a host carrying a control
        // character (`http://127.0.0.1\u{1}x:3000`). Every other
        // parse failure is rejected here, not retried leniently:
        // the lenient split strips brackets without validating
        // IPv6, so `https://[example.org]` would otherwise read as
        // host `example.org` and compare equal to
        // `https://example.org`.
        if !has_control_chars(authority) {
            return Err(invalid("malformed URL"));
        }
        return split_api_url_lenient(url);
    };
    let scheme = parsed.scheme().to_string();
    if scheme != "http" && scheme != "https" {
        return Err(invalid("scheme must be http or https"));
    }
    // A query or fragment after the authority would ride along
    // verbatim into every request built from the base: the path
    // would land inside the query. Refuse it here — this is the
    // read boundary — so a mistyped `[instances]` URL fails at
    // read time instead of going out as a mangled request.
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(invalid("must not contain a query or fragment"));
    }
    // The `url` crate parses `https://@host` with an empty username
    // and no password, so the parsed userinfo alone does not catch
    // it: the raw authority must carry no `@` at all.
    if !parsed.username().is_empty() || parsed.password().is_some() || authority.contains('@') {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "invalid API URL: must not contain userinfo ('@')".to_string(),
        ));
    }
    let host = match parsed.host() {
        Some(url::Host::Domain(domain)) => domain.to_string(),
        Some(url::Host::Ipv4(addr)) => addr.to_string(),
        Some(url::Host::Ipv6(addr)) => addr.to_string(),
        None => return Err(invalid("must have a host")),
    };
    if host.is_empty() {
        return Err(invalid("must have a host"));
    }
    let port = parsed.port();
    if port == Some(0) {
        return Err(invalid("invalid port"));
    }
    Ok((scheme, host, port))
}

/// Fallback split for API URLs the `url` crate cannot
/// represent: a host carrying a control character. Only a
/// control-character authority reaches here (see the call site);
/// this keeps the old string split for that remainder so the
/// credential-guidance flow can still round-trip a mistyped
/// `[instances]` URL into its TOML example. A bracketed host here
/// is still an IPv6 literal: the brackets come off only after the
/// content parses as one. The error strings match the strict
/// path's so callers see one vocabulary either way.
fn split_api_url_lenient(url: &str) -> Result<(String, String, Option<u16>), GeectlError> {
    let invalid =
        |what: &str| GeectlError::new(ErrorKind::InvalidInput, format!("invalid API URL: {what}"));
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| invalid("expected scheme://host"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(invalid("scheme must be http or https"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(invalid("must have a host"));
    }
    if rest[authority.len()..].contains(['?', '#']) {
        return Err(invalid("must not contain a query or fragment"));
    }
    if crate::url::authority_has_userinfo(authority) {
        // The URL is not echoed here: the authority before the `@`
        // is a credential, and the error must never carry one.
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "invalid API URL: must not contain userinfo ('@')".to_string(),
        ));
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, rest) = bracketed
            .split_once(']')
            .ok_or_else(|| invalid("unclosed IPv6 bracket"))?;
        // A bracketed host is an IPv6 literal: anything else
        // (`[example.org]`) is malformed, not a host spelled with
        // brackets — the brackets must not be stripped off a name
        // that is not an IPv6 address.
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid("invalid IPv6 host"));
        }
        let port = match rest.strip_prefix(':') {
            Some(port) => Some(parse_port(port).map_err(|_| invalid("invalid port"))?),
            None if rest.is_empty() => None,
            None => return Err(invalid("unexpected text after IPv6 host")),
        };
        (host.to_string(), port)
    } else {
        let parts: Vec<&str> = authority.split(':').collect();
        match parts.as_slice() {
            [host] => (host.to_string(), None),
            [host, port] => (
                host.to_string(),
                Some(parse_port(port).map_err(|_| invalid("invalid port"))?),
            ),
            _ => return Err(invalid("too many ':' in authority")),
        }
    };
    if host.is_empty() {
        return Err(invalid("must have a host"));
    }
    Ok((scheme, host.to_ascii_lowercase(), port))
}

/// Parse a port from an authority: digits only, 1-65535. Zero is not
/// a port a server listens on, and a non-numeric value is a typo.
fn parse_port(text: &str) -> Result<u16, ()> {
    if text.is_empty() || !text.chars().all(|c| c.is_ascii_digit()) {
        return Err(());
    }
    match text.parse::<u16>() {
        Ok(0) | Err(_) => Err(()),
        Ok(port) => Ok(port),
    }
}

/// The effective port of a split URL: the explicit one, else the
/// scheme default (443 for https, 80 for http).
fn effective_port(scheme: &str, port: Option<u16>) -> u16 {
    port.unwrap_or(if scheme == "https" { 443 } else { 80 })
}

/// True when two API base URLs name the same instance: same scheme,
/// same host (case-insensitive), same effective port. The spelling
/// does not matter — `https://api.opensuse.org` and
/// `https://api.opensuse.org:443` are the same instance, as are
/// `https://API.OPENSUSE.ORG` and the lowercase form.
pub fn same_api_url(a: &str, b: &str) -> Result<bool, GeectlError> {
    let (scheme_a, host_a, port_a) = split_api_url(a)?;
    let (scheme_b, host_b, port_b) = split_api_url(b)?;
    Ok(scheme_a == scheme_b
        && host_a == host_b
        && effective_port(&scheme_a, port_a) == effective_port(&scheme_b, port_b))
}

/// The alias whose configured URL matches `url` under
/// [`same_api_url`] — the first match in alias order — or `None`
/// when no alias names this URL. The alias is returned as written
/// in the config; the env-var names derive from its uppercased
/// form (see [`obs_alias_vars`] and [`gitea_alias_vars`]).
///
/// A malformed lookup URL is the caller's error, reported as
/// before. A malformed entry in the table matches nothing, so one
/// bad `[instances]` entry never poisons the lookup for the other
/// instances: a caller that reads per instance records that
/// entry's failure for the entry alone.
pub fn alias_for_url<'a>(
    url: &str,
    instances: &'a [(String, String)],
) -> Result<Option<&'a str>, GeectlError> {
    split_api_url(url)?;
    for (alias, instance_url) in instances {
        if same_api_url(url, instance_url).unwrap_or(false) {
            return Ok(Some(alias.as_str()));
        }
    }
    Ok(None)
}

/// The URL for one instance alias: the alias as written in the
/// config's `[instances]` table. An unknown alias is a `ConfigError`
/// naming the alias and the known aliases — an alias is not a
/// secret, and the user needs the spelling to fix it.
pub fn url_for_alias<'a>(
    instances: &'a [(String, String)],
    alias: &str,
) -> Result<&'a str, GeectlError> {
    for (known, url) in instances {
        if known == alias {
            return Ok(url.as_str());
        }
    }
    let known: Vec<&str> = instances.iter().map(|(alias, _)| alias.as_str()).collect();
    let hint = if known.is_empty() {
        "no instances are configured in [instances]".to_string()
    } else {
        format!("known instances: {}", known.join(", "))
    };
    Err(GeectlError::new(
        ErrorKind::ConfigError,
        format!("unknown instance {alias:?}; {hint}"),
    ))
}

/// The credential variable names for one instance alias: the alias
/// as written in the config, uppercased (env vars are conventionally
/// uppercase).
pub fn obs_alias_vars(alias: &str) -> (String, String, String, String, String, String) {
    let upper = alias.to_ascii_uppercase();
    (
        format!("{OBS_USERNAME_VAR}_{upper}"),
        format!("{OBS_PASSWORD_VAR}_{upper}"),
        format!("{OBS_PASSWORD_FILE_VAR}_{upper}"),
        format!("{OBS_APIKEY_VAR}_{upper}"),
        format!("{OBS_APIKEY_FILE_VAR}_{upper}"),
        format!("{OBS_SSH_KEY_VAR}_{upper}"),
    )
}

/// The credential variables to set for one matched instance
/// alias, as guidance: SSH Signature first (preferred), Basic
/// as a fallback only, Bearer qualified as instance-dependent
/// (api.opensuse.org rejects it). Every matched-alias
/// diagnostic renders this one hint, so the ordering and
/// qualification cannot diverge between paths. Guidance order
/// only: credential resolution precedence is
/// `resolve_obs_scope`'s.
fn obs_alias_credentials_hint(
    login_var: &str,
    basic_var: &str,
    basic_file_var: &str,
    bearer_var: &str,
    bearer_file_var: &str,
    ssh_key_var: &str,
) -> String {
    format!(
        "{login_var} and {ssh_key_var} (SSH Signature, preferred); \
         or {login_var} and {basic_var} (or {basic_file_var}) \
         (Basic, fallback only); ({bearer_var} (or {bearer_file_var}) \
         Bearer only on instances supporting it)"
    )
}

/// The `MissingCredentials` refusal for an OBS URL with nothing
/// configured anywhere, naming what to set: the matching alias's
/// variables (plus the plain variables when the URL is also the
/// configured default), the plain variables for the default URL,
/// or the `[instances]` entry to add for another URL. `basic_only`
/// names only the Basic variables, for
/// [`resolve_obs_basic_for_url`].
fn missing_obs_credentials(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    basic_only: bool,
) -> GeectlError {
    let plain = if basic_only {
        format!("({OBS_USERNAME_VAR} + {OBS_PASSWORD_VAR}[_FILE])")
    } else {
        OBS_CREDENTIALS_HINT.to_string()
    };
    if let Ok(Some(alias)) = alias_for_url(url, instances) {
        let (login_var, basic_var, basic_file_var, bearer_var, bearer_file_var, ssh_key_var) =
            obs_alias_vars(alias);
        let alias_vars = if basic_only {
            format!("{login_var} and {basic_var} (or {basic_file_var})")
        } else {
            obs_alias_credentials_hint(
                &login_var,
                &basic_var,
                &basic_file_var,
                &bearer_var,
                &bearer_file_var,
                &ssh_key_var,
            )
        };
        let default_suffix = if same_api_url(url, default_url).unwrap_or(false) {
            format!(
                " — or the plain variables {plain}, since this URL is also the configured default"
            )
        } else {
            String::new()
        };
        return GeectlError::new(
            ErrorKind::MissingCredentials,
            format!(
                "no OBS credentials configured for {}; instance alias '{alias}' matches this URL — set {alias_vars}{default_suffix}",
                crate::url::sanitize_url_for_error(url)
            ),
        );
    }
    if same_api_url(url, default_url).unwrap_or(false) {
        return GeectlError::new(
            ErrorKind::MissingCredentials,
            format!("no OBS credentials configured {plain}"),
        );
    }
    let alias_vars = if basic_only {
        "GEECTL_OBS_USERNAME_<ALIAS> and GEECTL_OBS_PASSWORD[_FILE]_<ALIAS>"
    } else {
        "GEECTL_OBS_USERNAME_<ALIAS> and GEECTL_OBS_SSH_KEY_<ALIAS> (SSH Signature, preferred), or GEECTL_OBS_USERNAME_<ALIAS> and GEECTL_OBS_PASSWORD[_FILE]_<ALIAS> (Basic, fallback only) (GEECTL_OBS_APIKEY[_FILE]_<ALIAS> Bearer only on instances supporting it)"
    };
    GeectlError::new(
        ErrorKind::MissingCredentials,
        format!(
            "no OBS credentials configured for {}; no instance alias matches it — add an [instances] entry for it in the config file and set {alias_vars} for that alias",
            crate::url::sanitize_url_for_error(url)
        ),
    )
}

/// The `MissingCredentials` refusal for a Gitea URL with nothing
/// configured anywhere, naming what to set — the Gitea twin of
/// [`missing_obs_credentials`].
fn missing_gitea_credentials(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
) -> GeectlError {
    if let Ok(Some(alias)) = alias_for_url(url, instances) {
        let (token_var, token_file_var) = gitea_alias_vars(alias);
        let default_suffix = if same_api_url(url, default_url).unwrap_or(false) {
            format!(
                " — or the plain {GITEA_TOKEN_VAR} (or {GITEA_TOKEN_FILE_VAR}), since this URL is also the configured default"
            )
        } else {
            String::new()
        };
        return GeectlError::new(
            ErrorKind::MissingCredentials,
            format!(
                "no Gitea token configured for {}; instance alias '{alias}' matches this URL — set {token_var} (or {token_file_var}){default_suffix}",
                crate::url::sanitize_url_for_error(url)
            ),
        );
    }
    if same_api_url(url, default_url).unwrap_or(false) {
        return GeectlError::new(
            ErrorKind::MissingCredentials,
            format!("no Gitea token configured ({GITEA_TOKEN_VAR} or {GITEA_TOKEN_FILE_VAR})"),
        );
    }
    GeectlError::new(
        ErrorKind::MissingCredentials,
        format!(
            "no Gitea token configured for {}; no instance alias matches it — add an [instances] entry for it in the config file and set GEECTL_GITEA_TOKEN_<ALIAS> (or GEECTL_GITEA_TOKEN_FILE_<ALIAS>) for that alias",
            crate::url::sanitize_url_for_error(url)
        ),
    )
}

/// Resolve OBS Basic credentials for one API URL, strictly:
/// everything authenticated, reads included — when nothing is
/// configured at all the resolution refuses with
/// `MissingCredentials` naming what to set, like a mutation,
/// instead of handing back a credential-less credential a caller
/// could read anonymously with. Precedence and the
/// never-forward rule are the inner resolution's (see
/// `resolve_obs_basic_for_url_inner`).
///
/// `open_file` is the same secret-file opener the general
/// resolver takes, even though this resolver only ever
/// returns Basic: an unmatched destination is classified by
/// resolving the default instance's scope in General mode
/// (nothing configured, configured-but-never-forwarded, or
/// malformed), and that scope may carry a file-backed SSH
/// key whose validity decides between
/// `CredentialsNotForwarded` and `ConfigError`. A matched
/// scope's SSH key is refused by presence, never opened.
pub fn resolve_obs_basic_for_url(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Credentials, GeectlError> {
    Ok(resolve_obs_basic_for_url_with_descriptor(
        url,
        default_url,
        instances,
        vars,
        read_file,
        open_file,
    )?
    .0)
}

/// The descriptor of the Basic credential
/// [`resolve_obs_basic_for_url`] resolves for one API URL,
/// strictly: the effective scope and the Basic source
/// variables, no secret. `MissingCredentials` when nothing
/// is configured, like the credential form.
pub fn resolve_obs_basic_for_url_descriptor(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<ResolvedCredential, GeectlError> {
    Ok(resolve_obs_basic_for_url_with_descriptor(
        url,
        default_url,
        instances,
        vars,
        read_file,
        open_file,
    )?
    .1)
}

/// The Basic credential for one API URL paired with its
/// descriptor, from the one resolution: a caller that both
/// uses the credential and selects or fingerprints it never
/// resolves twice and cannot see the two disagree.
pub fn resolve_obs_basic_for_url_with_descriptor(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<(Credentials, ResolvedCredential), GeectlError> {
    strict_resolved(
        resolve_obs_basic_for_url_inner(url, default_url, instances, vars, read_file, open_file)?,
        missing_obs_credentials(url, default_url, instances, true),
    )
}

/// The optional form of [`resolve_obs_basic_for_url`]: `None`
/// when nothing is configured at all, for a caller that must tell
/// absent from misconfigured (a status display, an optional arm
/// that is skipped, never read anonymously). A half-configured,
/// conflicting, or malformed set still fails closed, and
/// credentials configured for another instance still refuse to
/// forward.
pub fn resolve_obs_basic_for_url_optional(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Option<Credentials>, GeectlError> {
    match resolve_obs_basic_for_url_inner(url, default_url, instances, vars, read_file, open_file)?
    {
        (Credentials::None, _) => Ok(None),
        (credentials, _) => Ok(Some(credentials)),
    }
}

/// The optional descriptor form of
/// [`resolve_obs_basic_for_url_descriptor`]: `None` when
/// nothing is configured at all, the same fail-closed
/// refusals otherwise.
pub fn resolve_obs_basic_for_url_optional_descriptor(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Option<ResolvedCredential>, GeectlError> {
    Ok(optional_descriptor(resolve_obs_basic_for_url_inner(
        url,
        default_url,
        instances,
        vars,
        read_file,
        open_file,
    )?))
}

/// The optional paired form of
/// [`resolve_obs_basic_for_url_with_descriptor`]: `None`
/// when nothing is configured at all, the same fail-closed
/// refusals otherwise.
pub fn resolve_obs_basic_for_url_optional_with_descriptor(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
    Ok(optional_resolved(resolve_obs_basic_for_url_inner(
        url,
        default_url,
        instances,
        vars,
        read_file,
        open_file,
    )?))
}

/// Resolve OBS Basic credentials for one API URL: the
/// shared selection/resolution in Basic-only mode (see
/// [`select_obs_scope`]). The nothing-configured sentinel
/// is the inner result the strict/optional wrappers judge.
fn resolve_obs_basic_for_url_inner(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<ResolvedPair, GeectlError> {
    resolve_obs_url_mode(
        url,
        default_url,
        instances,
        ObsCredentialMode::BasicOnly,
        vars,
        read_file,
        open_file,
    )
}

/// The credential variable names of one OBS scope: the plain
/// variables, or one instance alias's.
struct ObsScopeVars {
    effective_scope: CredentialScope,
    bearer_var: EnvVarName,
    bearer_file_var: EnvVarName,
    login_var: EnvVarName,
    basic_var: EnvVarName,
    basic_file_var: EnvVarName,
    ssh_key_var: EnvVarName,
}

impl ObsScopeVars {
    fn plain() -> Self {
        ObsScopeVars {
            effective_scope: CredentialScope::Plain,
            bearer_var: OBS_APIKEY_VAR.into(),
            bearer_file_var: OBS_APIKEY_FILE_VAR.into(),
            login_var: OBS_USERNAME_VAR.into(),
            basic_var: OBS_PASSWORD_VAR.into(),
            basic_file_var: OBS_PASSWORD_FILE_VAR.into(),
            ssh_key_var: OBS_SSH_KEY_VAR.into(),
        }
    }

    fn alias(alias: &str) -> Self {
        let (login_var, basic_var, basic_file_var, bearer_var, bearer_file_var, ssh_key_var) =
            obs_alias_vars(alias);
        ObsScopeVars {
            effective_scope: CredentialScope::Alias(alias.to_string()),
            bearer_var: bearer_var.into(),
            bearer_file_var: bearer_file_var.into(),
            login_var: login_var.into(),
            basic_var: basic_var.into(),
            basic_file_var: basic_file_var.into(),
            ssh_key_var: ssh_key_var.into(),
        }
    }

    fn any_set(&self, vars: VarLookup<'_>) -> bool {
        self.names().iter().any(|name| vars(name).is_some())
    }

    /// Every variable name of this scope, in one place: the
    /// snapshot, presence and selection rules all read this
    /// list, so a new credential source cannot be added to
    /// resolution and forgotten by a sibling rule.
    fn names(&self) -> [&str; 6] {
        [
            &self.login_var,
            self.basic_var.as_str(),
            self.basic_file_var.as_str(),
            self.bearer_var.as_str(),
            self.bearer_file_var.as_str(),
            self.ssh_key_var.as_str(),
        ]
    }

    /// Whether this scope carries anything the given mode
    /// reads. Basic-only reads the username, the password
    /// sources and the SSH key (whose presence refuses);
    /// a Bearer token alone does not select the scope for a
    /// Basic-only caller.
    fn any_set_for(&self, mode: ObsCredentialMode, vars: VarLookup<'_>) -> bool {
        match mode {
            ObsCredentialMode::General => self.any_set(vars),
            ObsCredentialMode::BasicOnly => [
                &self.login_var,
                self.basic_var.as_str(),
                self.basic_file_var.as_str(),
                self.ssh_key_var.as_str(),
            ]
            .iter()
            .any(|name| vars(name).is_some()),
        }
    }

    /// What to set in this scope, as guidance, in precedence
    /// order. Every diagnostic naming a scope renders this,
    /// so ordering and variable names cannot diverge.
    fn hint(&self, mode: ObsCredentialMode) -> String {
        match mode {
            ObsCredentialMode::BasicOnly => format!(
                "{} and {} (or {})",
                self.login_var, self.basic_var, self.basic_file_var
            ),
            ObsCredentialMode::General => obs_alias_credentials_hint(
                &self.login_var,
                self.basic_var.as_str(),
                self.basic_file_var.as_str(),
                self.bearer_var.as_str(),
                self.bearer_file_var.as_str(),
                self.ssh_key_var.as_str(),
            ),
        }
    }
}

/// Which credential forms one resolution may return. The
/// general resolver applies SSH > Bearer > Basic precedence;
/// a Basic-only caller (a leaf whose protocol step needs a
/// password pair) gets Basic or a refusal naming the unset
/// that makes Basic legal — never a silent fallthrough to
/// another scope. One mode parameter on the shared
/// selection/resolution below, not a parallel resolver tree:
/// the parallel trees are what let each CR round fix one
/// path and leave its siblings contradicting it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ObsCredentialMode {
    General,
    BasicOnly,
}

/// The one scope a destination URL resolves credentials
/// from, selected once by [`select_obs_scope`].
enum ObsScopeSelection {
    /// Resolve from this scope. `alias` is `Some` when the
    /// scope is an instance alias's; `also_default` when that
    /// alias's URL is also the configured default, so the
    /// plain scope names the same instance and the
    /// cross-scope SSH/password refusal applies.
    Scope {
        scope: ObsScopeVars,
        alias: Option<String>,
        also_default: bool,
    },
    /// No scope names this URL: the plain credentials belong
    /// to the configured default and are never forwarded.
    Unmatched { guidance: String },
}

/// Select the credential scope for one destination URL — the
/// single selection rule every OBS resolution (general,
/// Basic-only, strict, optional, `--instance` via
/// [`ObsScopeSelection::for_instance`]) goes through:
///
/// 1. A matching alias carrying anything the mode reads
///    wins, resolved strictly from its own variables.
/// 2. Else the plain variables, when the URL is the
///    configured default (`default_url` — the instance the
///    plain scope belongs to, never the destination
///    repeated: a pinned destination with a custom default
///    must not inherit the custom instance's credentials).
/// 3. Else unmatched: never forward the default's
///    credentials, guidance names what to set.
fn select_obs_scope(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    mode: ObsCredentialMode,
    vars: VarLookup<'_>,
) -> Result<ObsScopeSelection, GeectlError> {
    let is_default = same_api_url(url, default_url).map_err(|e| {
        GeectlError::new(
            e.kind(),
            format!("configured default URL is invalid: {}", e.context),
        )
    })?;
    if let Some(alias) = alias_for_url(url, instances)? {
        let scope = ObsScopeVars::alias(alias);
        // A Bearer-only alias scope is configured for this
        // destination: Basic-only selects it (refusal naming
        // its Basic variables) unless it is also the
        // default, where the plain Basic pair names the
        // same instance and stays legal.
        let bearer_only_alias = mode == ObsCredentialMode::BasicOnly
            && !scope.any_set_for(mode, vars)
            && (vars(&scope.bearer_var).is_some() || vars(&scope.bearer_file_var).is_some());
        if scope.any_set_for(mode, vars) || (bearer_only_alias && !is_default) {
            return Ok(ObsScopeSelection::Scope {
                scope,
                alias: Some(alias.to_string()),
                also_default: is_default,
            });
        }
        if is_default {
            return Ok(ObsScopeSelection::Scope {
                scope: ObsScopeVars::plain(),
                alias: None,
                also_default: false,
            });
        }
        return Ok(ObsScopeSelection::Unmatched {
            guidance: format!(
                "instance alias '{alias}' matches this URL — set {}",
                scope.hint(mode)
            ),
        });
    }
    if is_default {
        return Ok(ObsScopeSelection::Scope {
            scope: ObsScopeVars::plain(),
            alias: None,
            also_default: false,
        });
    }
    // The example is rendered by the TOML serializer, not
    // `Debug`: `Debug` renders control characters as
    // `\u{...}`, which TOML rejects, so the copied example
    // would not parse.
    let example = toml::Value::String(url.to_string());
    let alias_hint = match mode {
        ObsCredentialMode::BasicOnly => {
            "GEECTL_OBS_USERNAME_<ALIAS> and GEECTL_OBS_PASSWORD[_FILE]_<ALIAS>".to_string()
        }
        ObsCredentialMode::General => "GEECTL_OBS_USERNAME_<ALIAS> and GEECTL_OBS_SSH_KEY_<ALIAS> (SSH Signature, preferred), or GEECTL_OBS_USERNAME_<ALIAS> and GEECTL_OBS_PASSWORD[_FILE]_<ALIAS> (Basic, fallback only) (GEECTL_OBS_APIKEY[_FILE]_<ALIAS> Bearer <redacted> on instances supporting it)".to_string(),
    };
    Ok(ObsScopeSelection::Unmatched {
        guidance: format!(
            "no instance alias matches it; add an [instances] entry for it in the config file (e.g. [instances] myinstance = {example}) and set {alias_hint} for that alias"
        ),
    })
}

impl ObsScopeSelection {
    /// The `--instance` selection: strictly the named alias's
    /// scope, plain variables never borrowed — except the
    /// same-instance cross-scope refusal when the alias URL
    /// is also the configured default.
    fn for_instance(
        alias: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<Self, GeectlError> {
        let alias_url = url_for_alias(instances, alias)?;
        Ok(ObsScopeSelection::Scope {
            scope: ObsScopeVars::alias(alias),
            alias: Some(alias.to_string()),
            // A malformed alias URL cannot establish
            // same-instance here; instance validation refuses
            // that spelling when the instance is read.
            also_default: same_api_url(alias_url, default_url).unwrap_or(false),
        })
    }
}

/// Resolve one selected scope in one mode — the single
/// resolution rule. The nothing-configured sentinel is
/// the inner result the strict and optional wrappers
/// judge; it never reaches a caller.
fn resolve_obs_selection(
    selection: ObsScopeSelection,
    url: &str,
    mode: ObsCredentialMode,
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<ResolvedPair, GeectlError> {
    match selection {
        ObsScopeSelection::Scope {
            scope,
            alias,
            also_default,
        } => {
            if alias.is_some() && also_default {
                refuse_cross_scope_ssh_and_password(&scope, vars)?;
            }
            resolve_obs_scope_mode(&scope, mode, vars, read_file, open_file)
        }
        ObsScopeSelection::Unmatched { guidance } => {
            // The plain scope is resolved only to tell
            // "nothing configured anywhere" (the sentinel)
            // from "configured for the default, never
            // forwarded" and from a half-configured plain
            // set, whose error carries the guidance too —
            // for this URL the plain variables are not the
            // ones to fix.
            // Evaluated in General mode whatever the caller
            // mode: the question is whether a credential is
            // configured for the default instance, and a
            // Basic-only refusal of the default's SSH key
            // would name the wrong scope's variables to unset.
            match resolve_obs_scope_mode(
                &ObsScopeVars::plain(),
                ObsCredentialMode::General,
                vars,
                read_file,
                open_file,
            ) {
                Ok((Credentials::None, _)) => Ok(no_credential()),
                Ok(_) => Err(GeectlError::new(
                    ErrorKind::CredentialsNotForwarded,
                    format!(
                        "no credentials configured for {}; {guidance} — the credentials configured for the default instance are never forwarded to another instance",
                        crate::url::sanitize_url_for_error(url)
                    ),
                )),
                Err(err) => Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    format!(
                        "{} — for {}, {guidance}",
                        err.context,
                        crate::url::sanitize_url_for_error(url)
                    ),
                )),
            }
        }
    }
}

/// The shared per-URL inner resolution both modes use.
fn resolve_obs_url_mode(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    mode: ObsCredentialMode,
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<ResolvedPair, GeectlError> {
    let selection = select_obs_scope(url, default_url, instances, mode, vars)?;
    resolve_obs_selection(selection, url, mode, vars, read_file, open_file)
}

/// Resolve one scope's OBS credentials in one mode — the
/// single precedence/conflict rule. General: Signature
/// (SSH key set), then Bearer, then Basic (password source
/// set); a password beside an SSH key is refused before
/// either validates, in both modes. Basic-only: the SSH
/// key refuses naming the unset before any password, else
/// the Basic pair. A set higher-precedence credential
/// short-circuits before lower ones validate. A username
/// alone is half a credential, a `ConfigError` naming the
/// scope's own variables.
fn resolve_obs_scope_mode(
    scope: &ObsScopeVars,
    mode: ObsCredentialMode,
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<ResolvedPair, GeectlError> {
    if vars(&scope.ssh_key_var).is_some()
        && (vars(&scope.basic_var).is_some() || vars(&scope.basic_file_var).is_some())
    {
        return Err(ssh_and_basic_refusal(
            &scope.ssh_key_var,
            &scope.basic_var,
            &scope.basic_file_var,
        ));
    }
    if mode == ObsCredentialMode::BasicOnly {
        if (vars(&scope.bearer_var).is_some() || vars(&scope.bearer_file_var).is_some())
            && vars(&scope.login_var).is_none()
            && vars(&scope.basic_var).is_none()
            && vars(&scope.basic_file_var).is_none()
            && vars(&scope.ssh_key_var).is_none()
        {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "a Bearer token is set ({}) but this resolver returns Basic only: set {} and {} (or {}) for Basic as a fallback only, or use the token through the general resolver",
                    scope.bearer_var, scope.login_var, scope.basic_var, scope.basic_file_var
                ),
            ));
        }
        return resolve_obs_basic_with(
            &scope.effective_scope,
            &scope.login_var,
            &scope.basic_var,
            &scope.basic_file_var,
            &scope.ssh_key_var,
            vars,
            read_file,
        );
    }
    if vars(&scope.ssh_key_var).is_some() {
        return resolve_obs_signature_with(
            &scope.effective_scope,
            &scope.login_var,
            &scope.ssh_key_var,
            vars,
            open_file,
        );
    }
    if vars(&scope.bearer_var).is_some() || vars(&scope.bearer_file_var).is_some() {
        return resolve_obs_bearer_with(
            &scope.effective_scope,
            &scope.bearer_var,
            &scope.bearer_file_var,
            vars,
            read_file,
        );
    }
    if vars(&scope.basic_var).is_some() || vars(&scope.basic_file_var).is_some() {
        return resolve_obs_basic_with(
            &scope.effective_scope,
            &scope.login_var,
            &scope.basic_var,
            &scope.basic_file_var,
            &scope.ssh_key_var,
            vars,
            read_file,
        );
    }
    if vars(&scope.login_var).is_some() {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "{} is set but no SSH key ({}) or password source ({} or {}) is",
                scope.login_var, scope.ssh_key_var, scope.basic_var, scope.basic_file_var
            ),
        ));
    }
    Ok(no_credential())
}

/// Resolve OBS credentials strictly for one named instance —
/// the `--instance` path. Only the alias's own variables resolve
/// (`GEECTL_OBS_APIKEY[_FILE]_<ALIAS>` /
/// `GEECTL_OBS_USERNAME_<ALIAS>` /
/// `GEECTL_OBS_PASSWORD[_FILE]_<ALIAS>` /
/// `GEECTL_OBS_SSH_KEY_<ALIAS>`); the plain variables
/// never apply here, and another instance's variables are never
/// borrowed. One cross-scope check does apply: when the alias
/// URL is also the configured default (`default_url`), the
/// plain and alias scopes name the same instance, so an SSH
/// key in one beside a password source in the other is
/// refused in both directions, exactly as on the per-URL
/// path — `--instance` is not an exception to the
/// same-instance rule. A missing credential for the named
/// instance is a `MissingCredentials` naming the variables to
/// set — it fails closed even when nothing is configured
/// anywhere, like [`resolve_obs_for_url`] — both refuse a
/// missing credential.
pub fn resolve_obs_for_instance(
    alias: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Credentials, GeectlError> {
    Ok(resolve_obs_for_instance_with_descriptor(
        alias,
        default_url,
        instances,
        vars,
        read_file,
        open_file,
    )?
    .0)
}

/// The descriptor of the credential
/// [`resolve_obs_for_instance`] resolves for one named
/// instance, strictly: the alias scope, the winning form,
/// and its source variables, no secret.
/// `MissingCredentials` when the alias carries nothing,
/// like the credential form.
pub fn resolve_obs_for_instance_descriptor(
    alias: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<ResolvedCredential, GeectlError> {
    Ok(resolve_obs_for_instance_with_descriptor(
        alias,
        default_url,
        instances,
        vars,
        read_file,
        open_file,
    )?
    .1)
}

/// The credential for one named instance paired with its
/// descriptor, from the one resolution.
pub fn resolve_obs_for_instance_with_descriptor(
    alias: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<(Credentials, ResolvedCredential), GeectlError> {
    let scope = ObsScopeVars::alias(alias);
    strict_resolved(
        resolve_obs_for_instance_inner(alias, default_url, instances, vars, read_file, open_file)?,
        GeectlError::new(
            ErrorKind::MissingCredentials,
            format!(
                "no credentials configured for instance {alias:?}; set {}",
                scope.hint(ObsCredentialMode::General)
            ),
        ),
    )
}

/// The `--instance` inner resolution: the shared
/// selection/resolution strictly from the alias scope. The
/// nothing-configured sentinel is the inner result the
/// strict/optional wrappers judge.
fn resolve_obs_for_instance_inner(
    alias: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<ResolvedPair, GeectlError> {
    let selection = ObsScopeSelection::for_instance(alias, default_url, instances)?;
    resolve_obs_selection(
        selection,
        url_for_alias(instances, alias)?,
        ObsCredentialMode::General,
        vars,
        read_file,
        open_file,
    )
}

/// Resolve OBS credentials strictly for one named instance,
/// when the alias carries credentials at all — the optional
/// form of [`resolve_obs_for_instance`]. `None` when no alias
/// credential variable is set: a status display reads the alias
/// as unconfigured, like the no-flag path when nothing is
/// configured at all. A set-but-misconfigured alias still fails
/// closed, and an unknown alias fails naming the known aliases.
pub fn resolve_obs_for_instance_optional(
    alias: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Option<Credentials>, GeectlError> {
    // The shared selection/resolution: an empty alias is
    // the sentinel (None here), but the same-instance
    // cross-scope refusal still fires first — the plain
    // scope names this instance, so its refused pair is
    // not "not configured".
    match resolve_obs_for_instance_inner(alias, default_url, instances, vars, read_file, open_file)?
    {
        (Credentials::None, _) => Ok(None),
        (credentials, _) => Ok(Some(credentials)),
    }
}

/// The optional descriptor form of
/// [`resolve_obs_for_instance_descriptor`]: `None` when the
/// alias carries nothing, the same fail-closed refusals
/// otherwise.
pub fn resolve_obs_for_instance_optional_descriptor(
    alias: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Option<ResolvedCredential>, GeectlError> {
    Ok(optional_descriptor(resolve_obs_for_instance_inner(
        alias,
        default_url,
        instances,
        vars,
        read_file,
        open_file,
    )?))
}

/// The optional paired form of
/// [`resolve_obs_for_instance_with_descriptor`]: `None`
/// when the alias carries nothing, the same fail-closed
/// refusals otherwise.
pub fn resolve_obs_for_instance_optional_with_descriptor(
    alias: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
    Ok(optional_resolved(resolve_obs_for_instance_inner(
        alias,
        default_url,
        instances,
        vars,
        read_file,
        open_file,
    )?))
}

/// Whether any credential variable is set for one named instance —
/// the `--instance` presence check. "Set" means exactly what the
/// resolver means by it: the variable is present in the lookup,
/// whatever its value. Nothing set at all reads as absent; any one
/// variable set reads as present, and resolution then decides
/// whether the set is well-formed — so a missing credential and a
/// half-set one differ here, without touching the resolver.
pub fn obs_instance_vars_set(alias: &str, vars: VarLookup<'_>) -> bool {
    ObsScopeVars::alias(alias).any_set(vars)
}

/// Resolve OBS credentials for one API URL, strictly:
/// everything authenticated, reads included — when nothing is
/// configured at all the resolution refuses with
/// `MissingCredentials` naming what to set, like a mutation,
/// instead of handing back a credential-less credential a caller
/// could read anonymously with. Precedence and the
/// never-forward rule are the inner resolution's (see
/// `resolve_obs_for_url_inner`).
pub fn resolve_obs_for_url(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Credentials, GeectlError> {
    Ok(resolve_obs_for_url_with_descriptor(
        url,
        default_url,
        instances,
        vars,
        read_file,
        open_file,
    )?
    .0)
}

/// The descriptor of the credential
/// [`resolve_obs_for_url`] resolves for one API URL,
/// strictly: the effective scope (a matching alias
/// carrying anything wins wholesale, else the plain scope
/// for the configured default), the winning form
/// (Signature, then Bearer, then Basic; a password beside
/// an SSH key is refused), and its source variables and
/// file path — no secret values. This is the entry point a
/// consumer selects, passes through, mounts, or
/// fingerprints by, instead of mirroring the precedence
/// rules. `MissingCredentials` when nothing is configured,
/// like the credential form.
pub fn resolve_obs_for_url_descriptor(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<ResolvedCredential, GeectlError> {
    Ok(resolve_obs_for_url_with_descriptor(
        url,
        default_url,
        instances,
        vars,
        read_file,
        open_file,
    )?
    .1)
}

/// The credential for one API URL paired with its
/// descriptor, from the one resolution: a caller that both
/// uses the credential and selects or fingerprints it never
/// resolves twice and cannot see the two disagree.
pub fn resolve_obs_for_url_with_descriptor(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<(Credentials, ResolvedCredential), GeectlError> {
    strict_resolved(
        resolve_obs_for_url_inner(url, default_url, instances, vars, read_file, open_file)?,
        missing_obs_credentials(url, default_url, instances, false),
    )
}

/// The optional form of [`resolve_obs_for_url`]: `None` when
/// nothing is configured at all, for a caller that must tell
/// absent from misconfigured (a status display, an optional arm
/// that is skipped, never read anonymously). A half-configured,
/// conflicting, or malformed set still fails closed, and
/// credentials configured for another instance still refuse to
/// forward.
pub fn resolve_obs_for_url_optional(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Option<Credentials>, GeectlError> {
    match resolve_obs_for_url_inner(url, default_url, instances, vars, read_file, open_file)? {
        (Credentials::None, _) => Ok(None),
        (credentials, _) => Ok(Some(credentials)),
    }
}

/// The optional descriptor form of
/// [`resolve_obs_for_url_descriptor`]: `None` when nothing
/// is configured at all, the same fail-closed refusals
/// otherwise.
pub fn resolve_obs_for_url_optional_descriptor(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Option<ResolvedCredential>, GeectlError> {
    Ok(optional_descriptor(resolve_obs_for_url_inner(
        url,
        default_url,
        instances,
        vars,
        read_file,
        open_file,
    )?))
}

/// The optional paired form of
/// [`resolve_obs_for_url_with_descriptor`]: `None` when
/// nothing is configured at all, the same fail-closed
/// refusals otherwise. A status display reads the
/// credential and its effective scope from the one
/// resolution instead of re-deriving the scope.
pub fn resolve_obs_for_url_optional_with_descriptor(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
    Ok(optional_resolved(resolve_obs_for_url_inner(
        url,
        default_url,
        instances,
        vars,
        read_file,
        open_file,
    )?))
}

/// Resolve OBS credentials for one API URL: the shared
/// selection/resolution in General mode (see
/// [`select_obs_scope`]).
fn resolve_obs_for_url_inner(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<ResolvedPair, GeectlError> {
    resolve_obs_url_mode(
        url,
        default_url,
        instances,
        ObsCredentialMode::General,
        vars,
        read_file,
        open_file,
    )
}

/// The plain-variable scope in General mode. Test-facing
/// shorthand for the one scope rule; production paths go
/// through selection.
#[cfg(test)]
fn resolve_obs_plain(
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Credentials, GeectlError> {
    Ok(resolve_obs_scope_mode(
        &ObsScopeVars::plain(),
        ObsCredentialMode::General,
        vars,
        read_file,
        open_file,
    )?
    .0)
}

/// Resolve OBS credentials for one call: the single rule every
/// command group resolves OBS credentials through, so a dry run and
/// a live run resolve the same environment the same way.
///
/// With `--instance`, strictly the flagged alias's own variables
/// (see [`resolve_obs_for_instance`]): a missing credential fails
/// closed. Without it, the per-URL resolution (see
/// [`resolve_obs_for_url`]): the matching alias's variables when
/// one matches, else the plain variables when the call's URL
/// is the configured default (`default_url`), which the plain
/// variables belong to. Absent credentials refuse with
/// `MissingCredentials` on both paths — everything
/// authenticated, reads included; half-configured
/// or malformed credentials are a `ConfigError` — in both modes,
/// so no group needs its own dry-run leniency branch — unless a
/// token is set for the same scope, in which case a half-configured
/// Basic pair is ignored, or an SSH key is set, in which case a
/// malformed token is ignored and a password source beside the
/// key is refused. Precedence within a scope is Signature,
/// then token, then Basic (see `resolve_obs_scope`).
pub fn resolve_for_call(
    url: &str,
    default_url: &str,
    instance: Option<&str>,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Credentials, GeectlError> {
    Ok(resolve_for_call_with_descriptor(
        url,
        default_url,
        instance,
        instances,
        vars,
        read_file,
        open_file,
    )?
    .0)
}

/// The descriptor of the credential [`resolve_for_call`]
/// resolves for one call: with `--instance` the flagged
/// alias's scope, without it the per-URL effective scope —
/// the one dispatch, described without its secret.
pub fn resolve_for_call_descriptor(
    url: &str,
    default_url: &str,
    instance: Option<&str>,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<ResolvedCredential, GeectlError> {
    Ok(resolve_for_call_with_descriptor(
        url,
        default_url,
        instance,
        instances,
        vars,
        read_file,
        open_file,
    )?
    .1)
}

/// The credential for one call paired with its descriptor,
/// from the one resolution.
pub fn resolve_for_call_with_descriptor(
    url: &str,
    default_url: &str,
    instance: Option<&str>,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<(Credentials, ResolvedCredential), GeectlError> {
    dispatch_for_call(
        instance,
        |alias| {
            resolve_obs_for_instance_with_descriptor(
                alias,
                default_url,
                instances,
                vars,
                read_file,
                open_file,
            )
        },
        || {
            resolve_obs_for_url_with_descriptor(
                url,
                default_url,
                instances,
                vars,
                read_file,
                open_file,
            )
        },
    )
}

/// One mode-independent credential dispatch for a call: the single
/// rule every command group resolves through, so a dry run and a
/// live run resolve the same environment the same way.
///
/// With `--instance`, strictly the flagged alias's own variables
/// (the `for_instance` arm); without it, the per-URL resolution
/// for the call's URL (the `for_url` arm). The dispatch itself
/// resolves nothing and adds no leniency: the arms are the
/// caller's, and a rule change here changes every call site, so
/// no group needs its own copy of the match.
pub fn dispatch_for_call<T>(
    instance: Option<&str>,
    for_instance: impl FnOnce(&str) -> Result<T, GeectlError>,
    for_url: impl FnOnce() -> Result<T, GeectlError>,
) -> Result<T, GeectlError> {
    match instance {
        Some(alias) => for_instance(alias),
        None => for_url(),
    }
}

/// Resolve the Gitea API token (Bearer) from the environment.
///
/// Sources (at most one): `GEECTL_GITEA_TOKEN`, or
/// `GEECTL_GITEA_TOKEN_FILE` (a file whose whole content is the token).
/// Returns [`Credentials::None`] when neither is set: one
/// credential source, not an operation resolution — the
/// operation-level resolver ([`resolve_gitea_bearer_for_url`])
/// refuses a missing token with `MissingCredentials`, and client
/// construction refuses it the same way. Both set is a
/// `ConfigError`: the source must be unambiguous. A malformed
/// token fails here, as `ConfigError` naming the variable.
pub fn resolve_gitea_bearer(
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Credentials, GeectlError> {
    Ok(resolve_gitea_bearer_with(
        &CredentialScope::Plain,
        GITEA_TOKEN_VAR,
        GITEA_TOKEN_FILE_VAR,
        vars,
        read_file,
    )?
    .0)
}

/// The descriptor of the plain-scope Gitea Bearer
/// credential [`resolve_gitea_bearer`] resolves: `None`
/// when nothing is configured, the same refusals otherwise.
pub fn resolve_gitea_bearer_descriptor(
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<ResolvedCredential>, GeectlError> {
    Ok(optional_descriptor(resolve_gitea_bearer_with(
        &CredentialScope::Plain,
        GITEA_TOKEN_VAR,
        GITEA_TOKEN_FILE_VAR,
        vars,
        read_file,
    )?))
}

/// The plain-scope Gitea Bearer credential paired with its
/// descriptor, from the one resolution; `None` when nothing
/// is configured, the same refusals otherwise.
pub fn resolve_gitea_bearer_with_descriptor(
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
    Ok(optional_resolved(resolve_gitea_bearer_with(
        &CredentialScope::Plain,
        GITEA_TOKEN_VAR,
        GITEA_TOKEN_FILE_VAR,
        vars,
        read_file,
    )?))
}

/// The same resolution as [`resolve_gitea_bearer`], but from the named
/// variables: the plain names for the configured instance, the
/// alias names (`GEECTL_GITEA_TOKEN_<ALIAS>` and friends) for one
/// other instance. The error messages name the variables actually
/// read, so an alias misconfiguration points at the alias names.
/// `scope` is the effective scope those variables belong to,
/// carried into the descriptor.
fn resolve_gitea_bearer_with(
    scope: &CredentialScope,
    token_var: &str,
    token_file_var: &str,
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<ResolvedPair, GeectlError> {
    let token = resolve_secret_source(token_var, token_file_var, vars, read_file)?;
    match token {
        None => Ok(no_credential()),
        Some(token) => {
            // The token names its own source on failure: a bad token
            // must not be attributed to the env variable when it came
            // from the file (or vice versa).
            let descriptor = ResolvedCredential::new(
                scope.clone(),
                CredentialForm::GiteaBearer,
                token.source_var.clone(),
                None,
                token.file_path.clone(),
                None,
                None,
            );
            let token = validate_bearer_token(token.value.expose())
                .map_err(|e| config_error(&token.source_var, e))?;
            Ok((Credentials::Bearer { token }, Some(descriptor)))
        }
    }
}

/// Resolve the SCM personal access token from the environment.
///
/// Sources (at most one): `GEECTL_SCM_TOKEN`, or
/// `GEECTL_SCM_TOKEN_FILE` (a file whose whole content is the
/// token). Returns `None` when neither is set. Both set is a
/// `ConfigError`: the source must be unambiguous. A malformed value
/// fails here, as `ConfigError` naming the variable, instead of at
/// the first request.
pub fn resolve_scm_token(
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<SecretValue>, GeectlError> {
    Ok(resolve_scm_token_with_descriptor(vars, read_file)?.0)
}

/// The descriptor of the SCM token [`resolve_scm_token`]
/// resolves: the plain scope (the SCM token has no alias
/// form) and its source variable or file, no secret.
/// `None` when nothing is configured, the same refusals
/// otherwise.
pub fn resolve_scm_token_descriptor(
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<ResolvedCredential>, GeectlError> {
    Ok(resolve_scm_token_with_descriptor(vars, read_file)?.1)
}

/// The SCM token paired with its descriptor, from the one
/// resolution; both `None` when nothing is configured.
pub fn resolve_scm_token_with_descriptor(
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<(Option<SecretValue>, Option<ResolvedCredential>), GeectlError> {
    let token = resolve_secret_source(SCM_TOKEN_VAR, SCM_TOKEN_FILE_VAR, vars, read_file)?;
    match token {
        None => Ok((None, None)),
        Some(token) => {
            // The failure names its own source: a bad token must not
            // be attributed to the env variable when it came from
            // the file (or vice versa).
            let descriptor = ResolvedCredential::new(
                CredentialScope::Plain,
                CredentialForm::ScmToken,
                token.source_var.clone(),
                None,
                token.file_path.clone(),
                None,
                None,
            );
            let token = validate_scm_token(token.value.expose())
                .map_err(|e| config_error(&token.source_var, e))?;
            Ok((Some(token), Some(descriptor)))
        }
    }
}

/// The credential variable names for one instance alias: the alias
/// as written in the config, uppercased (env vars are conventionally
/// uppercase).
pub fn gitea_alias_vars(alias: &str) -> (String, String) {
    let upper = alias.to_ascii_uppercase();
    (
        format!("{GITEA_TOKEN_VAR}_{upper}"),
        format!("{GITEA_TOKEN_FILE_VAR}_{upper}"),
    )
}

/// Resolve Gitea credentials strictly for one named instance —
/// the `--instance` path. Only the alias's own variables resolve
/// (`GEECTL_GITEA_TOKEN[_FILE]_<ALIAS>`); the plain variables
/// never apply here, and another instance's variables are never
/// borrowed. A missing token for the named instance is a
/// `MissingCredentials` naming the variables to set — it fails closed
/// even when nothing is configured anywhere, like
/// [`resolve_gitea_bearer_for_url`] — both refuse a missing
/// token. This resolves only the
/// token: the flag selects the account, never the host — the
/// caller pairs the token with the effective Gitea URL (see
/// [`crate::config::gitea_base_url`]), not the alias's URL.
pub fn resolve_gitea_for_instance(
    alias: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Credentials, GeectlError> {
    Ok(resolve_gitea_for_instance_with_descriptor(alias, instances, vars, read_file)?.0)
}

/// The descriptor of the Gitea credential
/// [`resolve_gitea_for_instance`] resolves for one named
/// instance, strictly: the alias scope and its token source
/// variable or file, no secret. `MissingCredentials` when
/// the alias carries nothing, like the credential form.
pub fn resolve_gitea_for_instance_descriptor(
    alias: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<ResolvedCredential, GeectlError> {
    Ok(resolve_gitea_for_instance_with_descriptor(alias, instances, vars, read_file)?.1)
}

/// The Gitea credential for one named instance paired with
/// its descriptor, from the one resolution.
pub fn resolve_gitea_for_instance_with_descriptor(
    alias: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<(Credentials, ResolvedCredential), GeectlError> {
    let (token_var, token_file_var) = gitea_alias_vars(alias);
    strict_resolved(
        resolve_gitea_for_instance_inner(alias, instances, vars, read_file)?,
        GeectlError::new(
            ErrorKind::MissingCredentials,
            format!(
                "no Gitea token configured for instance {alias:?}; set {token_var} or {token_file_var}"
            ),
        ),
    )
}

/// The `--instance` Gitea inner resolution: strictly the
/// alias's own variables. The nothing-configured sentinel
/// is the inner result the strict and optional wrappers
/// judge; it never reaches a caller.
fn resolve_gitea_for_instance_inner(
    alias: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<ResolvedPair, GeectlError> {
    let _ = url_for_alias(instances, alias)?;
    let (token_var, token_file_var) = gitea_alias_vars(alias);
    resolve_gitea_bearer_with(
        &CredentialScope::Alias(alias.to_string()),
        &token_var,
        &token_file_var,
        vars,
        read_file,
    )
}

/// Resolve Gitea credentials strictly for one named instance,
/// when the alias carries a token at all — the optional-token
/// form of [`resolve_gitea_for_instance`]. `None` when neither
/// alias token variable is set: an optional-arm operation proceeds
/// without one, like the no-flag path when nothing is configured
/// at all. A set-but-misconfigured alias token still fails
/// closed, and an unknown alias fails naming the known aliases.
pub fn resolve_gitea_for_instance_optional(
    alias: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<Credentials>, GeectlError> {
    match resolve_gitea_for_instance_inner(alias, instances, vars, read_file)? {
        (Credentials::None, _) => Ok(None),
        (credentials, _) => Ok(Some(credentials)),
    }
}

/// The optional descriptor form of
/// [`resolve_gitea_for_instance_descriptor`]: `None` when
/// neither alias token variable is set, the same
/// fail-closed refusals otherwise.
pub fn resolve_gitea_for_instance_optional_descriptor(
    alias: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<ResolvedCredential>, GeectlError> {
    Ok(optional_descriptor(resolve_gitea_for_instance_inner(
        alias, instances, vars, read_file,
    )?))
}

/// The optional paired form of
/// [`resolve_gitea_for_instance_with_descriptor`]: `None`
/// when neither alias token variable is set, the same
/// fail-closed refusals otherwise.
pub fn resolve_gitea_for_instance_optional_with_descriptor(
    alias: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
    Ok(optional_resolved(resolve_gitea_for_instance_inner(
        alias, instances, vars, read_file,
    )?))
}

/// Resolve the Gitea API token for one Gitea URL, strictly:
/// everything authenticated, reads included — when nothing is
/// configured at all the resolution refuses with
/// `MissingCredentials` naming what to set, like a mutation,
/// instead of handing back a credential-less credential a caller
/// could read anonymously with. Precedence and the
/// never-forward rule are the inner resolution's (see
/// `resolve_gitea_bearer_for_url_inner`).
pub fn resolve_gitea_bearer_for_url(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Credentials, GeectlError> {
    Ok(
        resolve_gitea_bearer_for_url_with_descriptor(url, default_url, instances, vars, read_file)?
            .0,
    )
}

/// The descriptor of the Gitea credential
/// [`resolve_gitea_bearer_for_url`] resolves for one Gitea
/// URL, strictly: the effective scope (a matching alias
/// carrying a token wins wholesale, else the plain scope
/// for the configured default) and its token source
/// variable or file — no secret. `MissingCredentials` when
/// nothing is configured, like the credential form.
pub fn resolve_gitea_bearer_for_url_descriptor(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<ResolvedCredential, GeectlError> {
    Ok(
        resolve_gitea_bearer_for_url_with_descriptor(url, default_url, instances, vars, read_file)?
            .1,
    )
}

/// The Gitea credential for one URL paired with its
/// descriptor, from the one resolution.
pub fn resolve_gitea_bearer_for_url_with_descriptor(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<(Credentials, ResolvedCredential), GeectlError> {
    strict_resolved(
        resolve_gitea_bearer_for_url_inner(url, default_url, instances, vars, read_file)?,
        missing_gitea_credentials(url, default_url, instances),
    )
}

/// The optional form of [`resolve_gitea_bearer_for_url`]: `None`
/// when nothing is configured at all, for a caller that must tell
/// absent from misconfigured (a status display, an optional arm
/// that is skipped, never read anonymously). A half-configured,
/// conflicting, or malformed set still fails closed, and
/// credentials configured for another instance still refuse to
/// forward.
pub fn resolve_gitea_bearer_for_url_optional(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<Credentials>, GeectlError> {
    match resolve_gitea_bearer_for_url_inner(url, default_url, instances, vars, read_file)? {
        (Credentials::None, _) => Ok(None),
        (credentials, _) => Ok(Some(credentials)),
    }
}

/// The optional descriptor form of
/// [`resolve_gitea_bearer_for_url_descriptor`]: `None` when
/// nothing is configured at all, the same fail-closed
/// refusals otherwise.
pub fn resolve_gitea_bearer_for_url_optional_descriptor(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<ResolvedCredential>, GeectlError> {
    Ok(optional_descriptor(resolve_gitea_bearer_for_url_inner(
        url,
        default_url,
        instances,
        vars,
        read_file,
    )?))
}

/// The optional paired form of
/// [`resolve_gitea_bearer_for_url_with_descriptor`]: `None`
/// when nothing is configured at all, the same fail-closed
/// refusals otherwise.
pub fn resolve_gitea_bearer_for_url_optional_with_descriptor(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
    Ok(optional_resolved(resolve_gitea_bearer_for_url_inner(
        url,
        default_url,
        instances,
        vars,
        read_file,
    )?))
}

/// Resolve the Gitea API token for one Gitea URL.
///
/// Precedence, in order:
/// 1. The matching alias's variables (`GEECTL_GITEA_TOKEN_<ALIAS>`
///    / `GEECTL_GITEA_TOKEN_FILE_<ALIAS>`, with `<ALIAS>` the
///    alias as written in the config file's `[instances]` table,
///    uppercased) win when any of them is set — resolved strictly
///    from that set, with the same rules as [`resolve_gitea_bearer`].
///    The alias is the one whose configured URL matches this URL
///    under [`same_api_url`].
/// 2. Otherwise the plain variables apply when the URL is the
///    configured default (`default_url`, compared with
///    [`same_api_url`]): one configured URL works exactly as before.
/// 3. Otherwise — a different URL, credentials configured for the
///    default, none for this URL — a `CredentialsNotForwarded` naming what to
///    set: the alias variables when an alias matches this URL, or
///    the `[instances]` entry to add when none does. The default's
///    credentials are never forwarded to another instance.
///
/// When nothing is configured at all the result is the
/// nothing-configured sentinel the strict and optional
/// wrappers above judge; it never reaches a caller.
fn resolve_gitea_bearer_for_url_inner(
    url: &str,
    default_url: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<ResolvedPair, GeectlError> {
    if let Some(alias) = alias_for_url(url, instances)? {
        let (token_var, token_file_var) = gitea_alias_vars(alias);
        let alias_set = vars(&token_var).is_some() || vars(&token_file_var).is_some();
        if alias_set {
            return resolve_gitea_bearer_with(
                &CredentialScope::Alias(alias.to_string()),
                &token_var,
                &token_file_var,
                vars,
                read_file,
            );
        }
        // No alias variables set: the URL may still be the
        // configured default, which takes the plain variables.
        if same_api_url(url, default_url)? {
            return resolve_gitea_bearer_with(
                &CredentialScope::Plain,
                GITEA_TOKEN_VAR,
                GITEA_TOKEN_FILE_VAR,
                vars,
                read_file,
            );
        }
        return resolve_gitea_unmatched_url(
            url,
            &format!(
                "instance alias '{alias}' matches this URL — set {token_var} (or {token_file_var})"
            ),
            vars,
            read_file,
        );
    }
    if same_api_url(url, default_url)? {
        return resolve_gitea_bearer_with(
            &CredentialScope::Plain,
            GITEA_TOKEN_VAR,
            GITEA_TOKEN_FILE_VAR,
            vars,
            read_file,
        );
    }
    // The example is rendered by the TOML serializer, not
    // `Debug`: `Debug` renders control characters as `\u{...}`,
    // which TOML rejects, so the copied example would not parse.
    let example = toml::Value::String(url.to_string());
    resolve_gitea_unmatched_url(
        url,
        &format!(
            "no instance alias matches it; add an [instances] entry for it in the config file (e.g. [instances] myinstance = {example}) and set GEECTL_GITEA_TOKEN_<ALIAS> (or GEECTL_GITEA_TOKEN_FILE_<ALIAS>) for that alias"
        ),
        vars,
        read_file,
    )
}

/// The fallback when neither alias nor plain variables apply to
/// this URL: `None` when nothing is configured at all, else a
/// `CredentialsNotForwarded` naming what to set (`guidance` — the alias
/// variables when an alias matches, the `[instances]` entry to add
/// when none does). The plain token, when configured, belongs to
/// the default instance and is never forwarded.
fn resolve_gitea_unmatched_url(
    url: &str,
    guidance: &str,
    vars: VarLookup<'_>,
    read_file: FileReader<'_>,
) -> Result<ResolvedPair, GeectlError> {
    match resolve_gitea_bearer(vars, read_file) {
        Ok(Credentials::None) => Ok(no_credential()),
        Ok(_) => Err(GeectlError::new(
            ErrorKind::CredentialsNotForwarded,
            format!(
                "no credentials configured for {}; {guidance} — the credentials configured for the default instance are never forwarded to another instance",
                crate::url::sanitize_url_for_error(url)
            ),
        )),
        // Both token sources set errors about the plain
        // variables — but for a different URL those are not the ones
        // to fix, so the error carries the guidance too.
        Err(err) => Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "{} — for {}, {guidance}",
                err.context,
                crate::url::sanitize_url_for_error(url)
            ),
        )),
    }
}

/// Resolve the Gitea SSH private key from the environment
/// (`GEECTL_GITEA_SSH_KEY`, a path). Returns [`Credentials::None`]
/// when it is not set. The key must exist and be a regular file, must
/// not be readable by group or other (unix mode `& 0o077` must be
/// zero), and must look like a PEM private key (`-----BEGIN ...
/// PRIVATE KEY-----`). Any of those failing is a `ConfigError` naming
/// the path and the fix — a private key other users can read, or a
/// public key passed as a private key, is a misconfiguration, not a
/// key. The key authenticates git operations only; the HTTP client
/// refuses it.
/// The SSH key variable for one instance alias: the alias as
/// written in the config, uppercased (env vars are conventionally
/// uppercase).
pub fn gitea_ssh_key_alias_vars(alias: &str) -> String {
    format!("{GITEA_SSH_KEY_VAR}_{}", alias.to_ascii_uppercase())
}

/// Validate one SSH key file and return it as a credential: the
/// file must be a regular file no other user can read, holding a
/// PEM private-key block.
fn validate_gitea_ssh_key(
    path: &Path,
    open_file: SecretFileOpener<'_>,
) -> Result<Credentials, GeectlError> {
    // One open for the mode and the content: the mode is of the file
    // that was opened, so the type and permission checks and the read
    // are on the same file — no second path resolution in between.
    // A key other users can read is a misconfiguration, and it should
    // not even be read — hence the permission check before the PEM
    // validation below.
    let (mode, content) = open_file(path).map_err(|e| {
        GeectlError::new(
            ErrorKind::ConfigError,
            format!("cannot read SSH key {}: {e}", path.display()),
        )
    })?;
    if let Some(mode) = mode {
        // The mode's file-type bits say what the path is: a symlink
        // (0o120000) or anything but a regular file (0o100000) is a
        // misconfiguration — the key must be the file itself, not a
        // link to one (a link's target can change under us). This
        // runs before the permission check, so a symlink is reported
        // as a symlink, not as "readable by group or other".
        if mode & 0o170000 != 0o100000 {
            let display = path.display();
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "SSH key {display} is not a regular file (mode {:o}); expected a plain file",
                    mode & 0o777
                ),
            ));
        }
        if mode & 0o077 != 0 {
            let display = path.display();
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!(
                    "SSH key {display} is readable by group or other (mode {:o}); run `chmod 600 {display}`",
                    mode & 0o777
                ),
            ));
        }
    }
    // A leading BOM or whitespace (editors and copy-paste add both)
    // must not make a real key look invalid, and a BEGIN without an
    // END is a truncated file, not a key.
    let pem = content.trim_start_matches('\u{feff}').trim_start();
    if !pem.starts_with("-----BEGIN ")
        || !pem.contains("PRIVATE KEY-----")
        || !pem.contains("-----END ")
    {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "SSH key {} does not look like a private key (expected a PEM '-----BEGIN ... PRIVATE KEY-----' block)",
                path.display()
            ),
        ));
    }
    Ok(Credentials::SshKey {
        path: path.to_path_buf(),
    })
}

/// Resolve the Gitea SSH private key from the environment
/// (`GEECTL_GITEA_SSH_KEY`, a path). Returns [`Credentials::None`]
/// when it is not set. The key must exist and be a regular file, must
/// not be readable by group or other (unix mode `& 0o077` must be
/// zero), and must look like a PEM private key (`-----BEGIN ...
/// PRIVATE KEY-----`). Any of those failing is a `ConfigError` naming
/// the path and the fix — a private key other users can read, or a
/// public key passed as a private key, is a misconfiguration, not a
/// key. The key authenticates git operations only; the HTTP client
/// refuses it.
pub fn resolve_gitea_ssh_key(
    vars: VarLookup<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Credentials, GeectlError> {
    match resolve_gitea_ssh_key_with_descriptor(vars, open_file)? {
        Some((credentials, _)) => Ok(credentials),
        None => Ok(Credentials::None),
    }
}

/// The descriptor of the plain-scope Gitea SSH key
/// [`resolve_gitea_ssh_key`] resolves: `None` when the
/// variable is not set, the same refusals otherwise.
pub fn resolve_gitea_ssh_key_descriptor(
    vars: VarLookup<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Option<ResolvedCredential>, GeectlError> {
    Ok(resolve_gitea_ssh_key_with_descriptor(vars, open_file)?.map(|(_, descriptor)| descriptor))
}

/// The plain-scope Gitea SSH key paired with its
/// descriptor, from the one resolution; `None` when the
/// variable is not set, the same refusals otherwise.
pub fn resolve_gitea_ssh_key_with_descriptor(
    vars: VarLookup<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
    let Some(path) = vars(GITEA_SSH_KEY_VAR) else {
        return Ok(None);
    };
    let path = PathBuf::from(path);
    let credentials = validate_gitea_ssh_key(&path, open_file)?;
    Ok(Some((
        credentials,
        ResolvedCredential::new(
            CredentialScope::Plain,
            CredentialForm::GiteaSshKey,
            GITEA_SSH_KEY_VAR.to_string(),
            None,
            Some(path),
            None,
            Some(SshKeyKind::PrivateKeyFile),
        ),
    )))
}

/// Resolve the Gitea SSH key for one named instance — the
/// `--instance` path. The alias's own variable
/// (`GEECTL_GITEA_SSH_KEY_<ALIAS>`) wins when set, else the plain
/// variable: the key is a git-transport credential, not an API
/// credential, so an alias without its own key keeps using the
/// single configured git key — ssh falls back to the agent and the
/// default keys, and the alias form exists so different instances
/// can have different deploy keys. `None` when neither is set. A
/// set-but-misconfigured key fails closed, never falling back to
/// the other variable, and an unknown alias fails naming the known
/// aliases.
pub fn resolve_gitea_ssh_key_for_instance(
    alias: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Option<Credentials>, GeectlError> {
    Ok(
        resolve_gitea_ssh_key_for_instance_with_descriptor(alias, instances, vars, open_file)?
            .map(|(credentials, _)| credentials),
    )
}

/// The descriptor of the Gitea SSH key
/// [`resolve_gitea_ssh_key_for_instance`] resolves for one
/// named instance: the effective scope is the alias when
/// its own variable is set and Plain when the plain key
/// serves the alias, so a consumer never has to mirror the
/// fallback rule to know which variable supplied the key.
/// `None` when neither variable is set, the same
/// fail-closed refusals otherwise.
pub fn resolve_gitea_ssh_key_for_instance_descriptor(
    alias: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Option<ResolvedCredential>, GeectlError> {
    Ok(
        resolve_gitea_ssh_key_for_instance_with_descriptor(alias, instances, vars, open_file)?
            .map(|(_, descriptor)| descriptor),
    )
}

/// The Gitea SSH key for one named instance paired with
/// its descriptor, from the one resolution; `None` when
/// neither variable is set, the same fail-closed refusals
/// otherwise.
pub fn resolve_gitea_ssh_key_for_instance_with_descriptor(
    alias: &str,
    instances: &[(String, String)],
    vars: VarLookup<'_>,
    open_file: SecretFileOpener<'_>,
) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
    let _ = url_for_alias(instances, alias)?;
    let alias_var = gitea_ssh_key_alias_vars(alias);
    let (scope, source_var, path) = if let Some(path) = vars(&alias_var) {
        (
            CredentialScope::Alias(alias.to_string()),
            alias_var,
            PathBuf::from(path),
        )
    } else if let Some(path) = vars(GITEA_SSH_KEY_VAR) {
        (
            CredentialScope::Plain,
            GITEA_SSH_KEY_VAR.to_string(),
            PathBuf::from(path),
        )
    } else {
        return Ok(None);
    };
    let credentials = validate_gitea_ssh_key(&path, open_file)?;
    Ok(Some((
        credentials,
        ResolvedCredential::new(
            scope,
            CredentialForm::GiteaSshKey,
            source_var,
            None,
            Some(path),
            None,
            Some(SshKeyKind::PrivateKeyFile),
        ),
    )))
}

/// The `.env` file name, looked up in the current working directory
/// only — never in a parent directory.
const DOTENV_FILE: &str = ".env";

/// The opt-in variable for `.env` loading: `GEECTL_DOTENV=1` in the
/// real process environment, never in the file itself. The file lives
/// in the working directory, which is a trust boundary — a `.env`
/// dropped into a checkout or unpacked from a tarball must not
/// redirect authed requests on its own. Only the literal value `1`
/// opts in, like `GEECTL_DEBUG` (see `resolve_debug` in `main.rs`).
const DOTENV_OPT_IN_VAR: &str = "GEECTL_DOTENV";

/// Whether the value of the opt-in variable opts into `.env` loading.
/// Pure, for tests: the real-environment read is in [`load_dotenv`].
fn dotenv_opted_in_from(value: Option<&str>) -> bool {
    value == Some("1")
}

/// Whether the `.env` content carries any `GEECTL_*` assignment: a
/// line — after an optional `export` prefix, glued or spaced — whose
/// key starts with `GEECTL_`. Comments and blank lines do not count,
/// and neither does a key that merely mentions geectl. Pure, for
/// tests. A file with no such line is not a geectl file at all, so
/// strictness (mode, malformed lines) never applies to it — a
/// conventional project `.env` for other tools must not fail a run.
fn dotenv_carries_geectl_keys(content: &str) -> bool {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    content.lines().any(|raw_line| {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim_start();
        if line.is_empty() || line.starts_with('#') {
            return false;
        }
        let line = line.strip_prefix("export").unwrap_or(line).trim_start();
        line.starts_with("GEECTL_")
    })
}

/// A `.env` error naming the file and the line, never the value: the
/// file holds secrets, so even a malformed line must not be echoed.
fn dotenv_error(path: &Path, lineno: usize, what: &str) -> GeectlError {
    GeectlError::new(
        ErrorKind::ConfigError,
        format!("{}: line {lineno}: {what}", path.display()),
    )
}

/// Parse `.env` content: one `KEY=value` per line, `#` comments,
/// blank lines, an optional `export` prefix followed by whitespace,
/// and optional single or double quotes around the value. No
/// variable interpolation and no multi-line values: a quote that does
/// not close on its line is malformed, and a `$` stays literal. Only
/// `GEECTL_*` keys are honoured — every other key is ignored without
/// parsing its value, so a project `.env` meant for other tools
/// cannot change geectl behaviour (a proxy or `GIT_*` variable, for
/// example). A key starting with `GEEC` that is not a valid
/// `GEECTL_*` key is a near-miss typo for a geectl variable, so it
/// fails rather than being silently ignored, like a malformed
/// `GEECTL_*` suffix. A key glued to `export` (`exportGEECTL_A`) is
/// the same kind of typo and fails too. The filter runs before the
/// syntax check: a line with no `=` is ignored unless it names a
/// geectl variable (or a near-miss typo for one), so a bare word in a
/// project `.env` for other tools cannot fail a run. A `GEECTL_*`
/// line with no `=`, an unterminated quote, text after a quoted
/// value, a near-miss `GEEC` prefix, a key glued to `export`, or a
/// `GEECTL_*` key with anything but ASCII letters, digits, or `_`
/// after the prefix is a `ConfigError` naming the file and the line.
///
/// An unquoted value runs to the end of the line, except that a `#`
/// preceded by whitespace starts a comment; a `#` inside quotes, or
/// not preceded by whitespace, is literal. Quoted values are literal
/// inside the quotes (no escapes); unquoted values are trimmed. A
/// duplicate key keeps its last value.
fn parse_dotenv(content: &str, path: &Path) -> Result<HashMap<String, String>, GeectlError> {
    let mut map = HashMap::new();
    // A leading BOM (editors and copy-paste add one) must not make
    // the first key look invalid.
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    for (index, raw_line) in content.lines().enumerate() {
        let lineno = index + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // `export` followed by any whitespace (space or tab),
        // not exactly one space: `export\tKEY=value` is the same
        // prefix. A key glued to `export` (`exportGEECTL_A`) is not.
        let line = line
            .strip_prefix("export")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .map(str::trim_start)
            .unwrap_or(line);
        // The filter runs before the syntax check: the candidate key
        // is the text before `=`, or the whole line when there is no
        // `=`. A line naming no geectl variable (and no near-miss typo
        // for one) is ignored whole, `=` or not — a project `.env`
        // for other tools may hold bare words. Only our own namespace
        // fails closed on a missing `=` or a bad suffix.
        let key = match line.find('=') {
            Some(eq) => line[..eq].trim_end(),
            None => line.trim_end(),
        };
        if key.is_empty() {
            return Err(dotenv_error(path, lineno, "expected KEY=value"));
        }
        // A key glued to `export` (`exportGEECTL_A`) is a typo for
        // an exported geectl variable, so it fails rather than being
        // silently ignored like any other non-geectl key.
        if let Some(rest) = key.strip_prefix("export")
            && rest.starts_with("GEEC")
        {
            return Err(dotenv_error(path, lineno, "invalid variable name"));
        }
        if !key.starts_with("GEECTL_") {
            // A near-miss prefix is a typo for a geectl variable, so
            // it fails rather than being silently ignored: the user
            // meant to configure geectl.
            if key.starts_with("GEEC") {
                return Err(dotenv_error(path, lineno, "invalid variable name"));
            }
            continue;
        }
        let Some(eq) = line.find('=') else {
            return Err(dotenv_error(path, lineno, "expected KEY=value"));
        };
        // A GEECTL_* key that is not a plain variable name is a typo
        // for a geectl variable, so it fails rather than being
        // silently ignored: the user meant to configure geectl.
        let suffix = &key["GEECTL_".len()..];
        if suffix.is_empty()
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(dotenv_error(path, lineno, "invalid variable name"));
        }
        let raw_value = line[eq + 1..].trim_start();
        let value = if let Some(rest) = raw_value.strip_prefix('\'') {
            let Some(end) = rest.find('\'') else {
                return Err(dotenv_error(path, lineno, "unterminated quote"));
            };
            check_dotenv_trailing(&rest[end + 1..], path, lineno)?;
            rest[..end].to_string()
        } else if let Some(rest) = raw_value.strip_prefix('"') {
            let Some(end) = rest.find('"') else {
                return Err(dotenv_error(path, lineno, "unterminated quote"));
            };
            check_dotenv_trailing(&rest[end + 1..], path, lineno)?;
            rest[..end].to_string()
        } else {
            // Unquoted: to the end of the line, minus a comment
            // starting at a `#` preceded by whitespace — or at the
            // start of the value, where there is no value before it.
            let comment = raw_value
                .char_indices()
                .find(|(i, c)| {
                    *c == '#' && (*i == 0 || raw_value.as_bytes()[i - 1].is_ascii_whitespace())
                })
                .map(|(i, _)| i);
            match comment {
                Some(comment) => raw_value[..comment].trim_end().to_string(),
                None => raw_value.trim_end().to_string(),
            }
        };
        map.insert(key.to_string(), value);
    }
    Ok(map)
}

/// The text after a quoted `.env` value must be nothing but
/// whitespace and an optional `#` comment; anything else is a
/// malformed line.
fn check_dotenv_trailing(text: &str, path: &Path, lineno: usize) -> Result<(), GeectlError> {
    let trailing = text.trim_start();
    if trailing.is_empty() || trailing.starts_with('#') {
        Ok(())
    } else {
        Err(dotenv_error(
            path,
            lineno,
            "unexpected text after quoted value",
        ))
    }
}

/// Load and parse the `.env` file at `path`: `Ok(None)` when the
/// file is missing, or when it carries no `GEECTL_*` key — a missing
/// file is not an error, and a file for other tools is ignored whole,
/// whatever its mode or syntax. Any other failure is a `ConfigError`
/// naming the file (and the line, for a malformed line) and never the
/// value. The file is read through [`open_secret_file_production`],
/// so it must be a regular file, at most [`MAX_SECRET_FILE_BYTES`]
/// long, and not a symlink; and a file readable by group or other is
/// refused, like the SSH key in [`resolve_gitea_ssh_key`] — it holds
/// secrets, so a warning would leave the secret readable. On
/// non-Unix there is no mode to check (`None`): the explicit opt-in
/// in [`load_dotenv`] is the guard there, not a permission check.
fn load_dotenv_at(path: &Path) -> Result<Option<HashMap<String, String>>, GeectlError> {
    let (mode, content) = match open_secret_file_production(path) {
        Ok(found) => found,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(GeectlError::new(
                ErrorKind::ConfigError,
                format!("cannot read {}: {err}", path.display()),
            ));
        }
    };
    // Strictness applies only to a file that carries geectl keys:
    // a project `.env` for other tools is ignored whole, whatever
    // its mode or syntax, so a conventional 0644 file never fails a
    // run that does not use it.
    if !dotenv_carries_geectl_keys(&content) {
        return Ok(None);
    }
    if let Some(mode) = mode
        && mode & 0o077 != 0
    {
        return Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!(
                "{} is readable by group or other (mode {:o}); run `chmod 600 {}`",
                path.display(),
                mode & 0o777,
                path.display()
            ),
        ));
    }
    parse_dotenv(&content, path).map(Some)
}

/// The `.env` file, loaded once per process: the first caller reads
/// it, every later caller reuses the same snapshot, so the file
/// cannot change under a run between the startup load in `main.rs`
/// and a later [`snapshot_env`] call. [`load_dotenv_at`] stays
/// uncached, for tests that load explicit paths.
#[cfg(not(test))]
static DOTENV_CACHE: OnceLock<Result<Option<HashMap<String, String>>, GeectlError>> =
    OnceLock::new();

/// Load the `.env` file from the current working directory, if
/// present — see [`load_dotenv_at`]. The file is looked up in the
/// working directory only, never in a parent directory, and only
/// when the environment opts in with `GEECTL_DOTENV=1`: without
/// the opt-in the file is never read, so a stray `.env` in a
/// working copy cannot change a run. A `GEECTL_DOTENV=1` line in
/// the file itself never opts in. The loaded snapshot is cached
/// for the process.
pub fn load_dotenv() -> Result<Option<HashMap<String, String>>, GeectlError> {
    // Under `cfg(test)` the opt-in is pinned per test thread
    // (see `crate::env`), so the process-wide cache would leak
    // one test's opt-in into every later test: read uncached.
    #[cfg(test)]
    {
        load_dotenv_uncached()
    }
    #[cfg(not(test))]
    {
        DOTENV_CACHE.get_or_init(load_dotenv_uncached).clone()
    }
}

/// Read the working-directory `.env` file once, uncached: the
/// `OnceLock` initializer for [`load_dotenv`].
fn load_dotenv_uncached() -> Result<Option<HashMap<String, String>>, GeectlError> {
    if !dotenv_opted_in_from(crate::env::var(DOTENV_OPT_IN_VAR).ok().as_deref()) {
        return Ok(None);
    }
    load_dotenv_at(Path::new(DOTENV_FILE))
}

/// Merge one environment snapshot: the real process environment
/// wins, and the `.env` file fills only the names the environment
/// leaves unset. Pure, for tests: the process environment is not
/// touched here. Test-only: production snapshots keep origins
/// (see `merge_snapshot_with_origins`).
#[cfg(test)]
pub(crate) fn merge_snapshot(
    names: &[&str],
    real: &HashMap<String, String>,
    dotenv: &HashMap<String, String>,
) -> HashMap<String, String> {
    merge_snapshot_with_origins(names, real, dotenv).values
}

/// One environment snapshot with the origin of every value:
/// the merged values resolution reads, and whether each came
/// from the process environment or the `.env` file. The
/// descriptor entry points stamp these origins into the
/// descriptor from the same snapshot that resolved the
/// credential, so a `.env`-supplied variable is never
/// described as process-environment passthrough.
struct EnvSnapshot {
    values: HashMap<String, String>,
    origins: HashMap<String, CredentialVarOrigin>,
}

impl EnvSnapshot {
    /// Stamp this snapshot's origins into a paired
    /// resolution's descriptor.
    fn stamped(
        &self,
        pair: (Credentials, ResolvedCredential),
    ) -> (Credentials, ResolvedCredential) {
        let (credentials, mut descriptor) = pair;
        descriptor.stamp_origins(&self.origins);
        (credentials, descriptor)
    }

    /// Stamp this snapshot's origins into an optional paired
    /// resolution's descriptor.
    fn stamped_optional(
        &self,
        pair: Option<(Credentials, ResolvedCredential)>,
    ) -> Option<(Credentials, ResolvedCredential)> {
        pair.map(|pair| self.stamped(pair))
    }
}

/// Merge one environment snapshot keeping origins: the real
/// process environment wins, and the `.env` file fills only
/// the names the environment leaves unset. Pure, for tests.
fn merge_snapshot_with_origins(
    names: &[&str],
    real: &HashMap<String, String>,
    dotenv: &HashMap<String, String>,
) -> EnvSnapshot {
    let mut values = HashMap::new();
    let mut origins = HashMap::new();
    for name in names {
        if let Some(value) = real.get(*name) {
            values.insert(name.to_string(), value.clone());
            origins.insert(name.to_string(), CredentialVarOrigin::ProcessEnv);
        } else if let Some(value) = dotenv.get(*name) {
            values.insert(name.to_string(), value.clone());
            origins.insert(name.to_string(), CredentialVarOrigin::Dotenv);
        }
    }
    EnvSnapshot { values, origins }
}

/// Read the named environment variables once, into a map, merging
/// the `.env` file from the current working directory underneath:
/// a real process environment variable wins over the same key in the
/// file, and the file fills only the names the environment leaves
/// unset (see [`load_dotenv`]). A set variable that is not valid
/// UTF-8 is a `ConfigError` naming the variable — it must not
/// silently become "not set": the user configured a credential and
/// would get a confusing "nothing configured" outcome instead of an
/// error. The `.env` file loads only with explicit opt-in (see
/// [`load_dotenv`]) and only when it carries `GEECTL_*` keys; it
/// loads even when every requested variable is already set: once
/// opted into, a malformed file is a misconfiguration, not a value
/// the caller happens not to need. The file is read once per process
/// and the snapshot reused, so every call in a run sees the same
/// file.
///
/// Reading each variable once (instead of a check pass plus a read
/// pass) means resolution sees one consistent view of the
/// environment: a variable cannot be checked, then changed, then
/// read as a different value. Consumers read from the returned map
/// (see the `VarLookup` closures in the providers, and
/// `crate::config`).
pub(crate) fn snapshot_env(names: &[&str]) -> Result<HashMap<String, String>, GeectlError> {
    Ok(snapshot_env_with_origins(names)?.values)
}

/// [`snapshot_env`] keeping each value's origin, for the
/// descriptor entry points.
fn snapshot_env_with_origins(names: &[&str]) -> Result<EnvSnapshot, GeectlError> {
    let mut real = HashMap::new();
    for name in names {
        if let Some(value) = crate::env::var_os(name) {
            let value = value.into_string().map_err(|_| {
                GeectlError::new(ErrorKind::ConfigError, format!("{name} is not valid UTF-8"))
            })?;
            real.insert(name.to_string(), value);
        }
    }
    let dotenv = load_dotenv()?.unwrap_or_default();
    Ok(merge_snapshot_with_origins(names, &real, &dotenv))
}

/// One OBS credential destination: the URL credentials will
/// be sent to, and the configured default URL the plain
/// variable scope belongs to. Two bare `&str`s swapped
/// silently — a pinned production destination passed as
/// both selected a custom default's plain credentials for
/// production. [`ObsTarget::pinned`] names both roles at
/// the call site: a fixed destination, plain scope still
/// the configured default, so a custom default's
/// credentials are never forwarded to it.
#[derive(Clone, Copy, Debug)]
pub struct ObsTarget<'a> {
    destination: &'a str,
    plain_scope_url: &'a str,
}

impl<'a> ObsTarget<'a> {
    pub fn pinned(destination: &'a str, configured_default_url: &'a str) -> Self {
        ObsTarget {
            destination,
            plain_scope_url: configured_default_url,
        }
    }
    pub fn destination(&self) -> &'a str {
        self.destination
    }

    /// The configured default URL the plain variable scope
    /// belongs to.
    pub fn plain_scope_url(&self) -> &'a str {
        self.plain_scope_url
    }
}

/// OBS credentials from the process environment. See
/// [`resolve_obs_for_url`] for the variables and the rules.
pub struct EnvObsAuth;

impl EnvObsAuth {
    /// OBS credentials for one API URL from the process
    /// environment: an API token (Bearer), a username/password
    /// pair (Basic), or a username + SSH key (Signature). See
    /// [`resolve_obs_for_url`] for the
    /// precedence and the fail-clear rule. `instances` is the
    /// config file's `[instances]` table: the alias variables for
    /// the matching alias are snapshotted alongside the plain ones,
    /// so resolution sees one consistent view of the environment.
    pub fn credentials_for_url(
        url: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<Credentials, GeectlError> {
        let env = Self::snapshot_for_url(url, instances)?;
        resolve_obs_for_url(
            url,
            default_url,
            instances,
            &|name| env.values.get(name).cloned(),
            &read_secret_file_production,
            &open_secret_file_production,
        )
    }

    /// OBS credentials for one typed [`ObsTarget`], whose
    /// constructor names the destination and plain-scope roles.
    pub fn credentials_for_target(
        target: ObsTarget<'_>,
        instances: &[(String, String)],
    ) -> Result<Credentials, GeectlError> {
        Self::credentials_for_url(target.destination, target.plain_scope_url, instances)
    }

    /// The optional form of [`Self::credentials_for_url`]: `None` when
    /// nothing is configured at all (see
    /// [`resolve_obs_for_url_optional`]), for a caller that must
    /// tell absent from misconfigured. Never a credential-less
    /// read: the caller skips the arm or reports it unconfigured.
    pub fn credentials_for_url_optional(
        url: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<Option<Credentials>, GeectlError> {
        let env = Self::snapshot_for_url(url, instances)?;
        resolve_obs_for_url_optional(
            url,
            default_url,
            instances,
            &|name| env.values.get(name).cloned(),
            &read_secret_file_production,
            &open_secret_file_production,
        )
    }

    /// One environment snapshot for a URL resolution: the plain
    /// variables plus the matching alias's, so the strict and
    /// optional forms read the same consistent view.
    fn snapshot_for_url(
        url: &str,
        instances: &[(String, String)],
    ) -> Result<EnvSnapshot, GeectlError> {
        let mut names: Vec<String> = ObsScopeVars::plain()
            .names()
            .iter()
            .map(|n| n.to_string())
            .collect();
        if let Some(alias) = alias_for_url(url, instances)? {
            names.extend(
                ObsScopeVars::alias(alias)
                    .names()
                    .iter()
                    .map(|n| n.to_string()),
            );
        }
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        snapshot_env_with_origins(&refs)
    }

    /// One environment snapshot for an instance resolution: the
    /// alias variables plus the plain ones, so the same-instance
    /// cross-scope check (alias URL also the configured default)
    /// reads one consistent view alongside the alias scope.
    fn snapshot_for_instance(
        alias: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<EnvSnapshot, GeectlError> {
        // Plain variables only when the alias URL is also
        // the configured default (the cross-scope check
        // reads them); otherwise plain is never read, and a
        // malformed plain variable must not fail an
        // unrelated instance resolution.
        let mut names: Vec<String> = ObsScopeVars::alias(alias)
            .names()
            .iter()
            .map(|n| n.to_string())
            .collect();
        let also_default = url_for_alias(instances, alias)
            .map(|url| same_api_url(url, default_url).unwrap_or(false))
            .unwrap_or(false);
        if also_default {
            names.extend(ObsScopeVars::plain().names().iter().map(|n| n.to_string()));
        }
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        snapshot_env_with_origins(&refs)
    }

    /// OBS credentials strictly for one named instance from the
    /// process environment — the `--instance` path. See
    /// [`resolve_obs_for_instance`]: only the alias's own variables
    /// resolve (the plain scope only feeds the same-instance
    /// cross-scope check when the alias URL is `default_url`),
    /// and a missing credential fails closed.
    pub fn credentials_for_instance(
        alias: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<Credentials, GeectlError> {
        let env = Self::snapshot_for_instance(alias, default_url, instances)?;
        resolve_obs_for_instance(
            alias,
            default_url,
            instances,
            &|name| env.values.get(name).cloned(),
            &read_secret_file_production,
            &open_secret_file_production,
        )
    }
    /// OBS credentials strictly for one named instance from the
    /// process environment, when the alias carries credentials at
    /// all — the `--instance` path for credentials that are
    /// optional. `None` when no alias credential variable is set:
    /// a status display reads the alias as unconfigured, like the
    /// no-flag path when nothing is configured at all. A
    /// set-but-misconfigured alias still fails closed, like
    /// [`Self::credentials_for_instance`], and an unknown alias fails
    /// naming the known aliases.
    pub fn credentials_for_instance_optional(
        alias: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<Option<Credentials>, GeectlError> {
        let env = Self::snapshot_for_instance(alias, default_url, instances)?;
        resolve_obs_for_instance_optional(
            alias,
            default_url,
            instances,
            &|name| env.values.get(name).cloned(),
            &read_secret_file_production,
            &open_secret_file_production,
        )
    }

    /// Whether any credential variable is set for one named instance
    /// from the process environment — the `--instance` presence
    /// check (see [`obs_instance_vars_set`]). The alias variables
    /// are the same variable set [`Self::credentials_for_instance`]
    /// resolves, snapshotted again for this check. The resolver
    /// itself still fails closed on a missing credential.
    pub fn obs_instance_has_any_credential(alias: &str) -> Result<bool, GeectlError> {
        let (login_var, basic_var, basic_file_var, bearer_var, bearer_file_var, ssh_key_var) =
            obs_alias_vars(alias);
        let names = [
            login_var,
            basic_var,
            basic_file_var,
            bearer_var,
            bearer_file_var,
            ssh_key_var,
        ];
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let env = snapshot_env_with_origins(&refs)?;
        Ok(obs_instance_vars_set(alias, &|name| {
            env.values.get(name).cloned()
        }))
    }

    /// Whether any OBS credential variable is set anywhere in the
    /// process environment — the plain variables or any configured
    /// alias's — the absent-vs-misconfigured split for the
    /// `--instance` gates: nothing set anywhere is absent, and a
    /// lenient identity lookup proceeds with none; anything
    /// set anywhere means the flagged alias's absence is a
    /// misconfiguration, and the strict resolve fails closed
    /// naming the alias's variables. One snapshot over the plain
    /// variables and every configured alias's, so `.env`-merged
    /// values count as set and a non-UTF-8 value fails here as
    /// it would in resolution.
    pub fn obs_has_any_credential(instances: &[(String, String)]) -> Result<bool, GeectlError> {
        let mut names = vec![
            OBS_USERNAME_VAR.to_string(),
            OBS_PASSWORD_VAR.to_string(),
            OBS_PASSWORD_FILE_VAR.to_string(),
            OBS_APIKEY_VAR.to_string(),
            OBS_APIKEY_FILE_VAR.to_string(),
            OBS_SSH_KEY_VAR.to_string(),
        ];
        for (alias, _) in instances {
            let (login_var, basic_var, basic_file_var, bearer_var, bearer_file_var, ssh_key_var) =
                obs_alias_vars(alias);
            names.extend([
                login_var,
                basic_var,
                basic_file_var,
                bearer_var,
                bearer_file_var,
                ssh_key_var,
            ]);
        }
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        Ok(!snapshot_env(&refs)?.is_empty())
    }

    /// OBS credentials for one call from the process environment:
    /// the one mode-independent resolver (see
    /// [`dispatch_for_call`]). With `--instance`, strictly the
    /// flagged alias's own variables; without it, the per-URL
    /// resolution for the call's URL. The alias variables for the
    /// matching alias are snapshotted alongside the plain ones, so
    /// resolution sees one consistent view of the environment.
    pub fn credentials_for_call(
        url: &str,
        default_url: &str,
        instance: Option<&str>,
        instances: &[(String, String)],
    ) -> Result<Credentials, GeectlError> {
        dispatch_for_call(
            instance,
            |alias| Self::credentials_for_instance(alias, default_url, instances),
            || Self::credentials_for_url(url, default_url, instances),
        )
    }

    /// The descriptor of the OBS credential for one API URL
    /// from the process environment, strictly: the effective
    /// scope, winning form, and source variables of
    /// [`Self::credentials_for_url`], no secret. See
    /// [`resolve_obs_for_url_descriptor`].
    pub fn descriptor_for_url(
        url: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<ResolvedCredential, GeectlError> {
        Ok(Self::credentials_and_descriptor_for_url(url, default_url, instances)?.1)
    }

    /// The OBS credential for one API URL paired with its
    /// descriptor, from one environment snapshot and one
    /// resolution.
    pub fn credentials_and_descriptor_for_url(
        url: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<(Credentials, ResolvedCredential), GeectlError> {
        let env = Self::snapshot_for_url(url, instances)?;
        Ok(env.stamped(resolve_obs_for_url_with_descriptor(
            url,
            default_url,
            instances,
            &|name| env.values.get(name).cloned(),
            &read_secret_file_production,
            &open_secret_file_production,
        )?))
    }

    /// The descriptor of the OBS credential for one typed
    /// [`ObsTarget`] from the process environment, strictly:
    /// the descriptor counterpart of
    /// [`Self::credentials_for_target`], so a pinned
    /// destination's consumer never re-derives the
    /// plain-scope role to describe it.
    pub fn descriptor_for_target(
        target: ObsTarget<'_>,
        instances: &[(String, String)],
    ) -> Result<ResolvedCredential, GeectlError> {
        Ok(Self::credentials_and_descriptor_for_target(target, instances)?.1)
    }

    /// The OBS credential for one typed [`ObsTarget`] paired
    /// with its descriptor, from one environment snapshot
    /// and one resolution.
    pub fn credentials_and_descriptor_for_target(
        target: ObsTarget<'_>,
        instances: &[(String, String)],
    ) -> Result<(Credentials, ResolvedCredential), GeectlError> {
        Self::credentials_and_descriptor_for_url(
            target.destination,
            target.plain_scope_url,
            instances,
        )
    }

    /// The optional descriptor form of
    /// [`Self::descriptor_for_url`]: `None` when nothing is
    /// configured at all.
    pub fn descriptor_for_url_optional(
        url: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<Option<ResolvedCredential>, GeectlError> {
        Ok(
            Self::credentials_and_descriptor_for_url_optional(url, default_url, instances)?
                .map(|(_, descriptor)| descriptor),
        )
    }

    /// The descriptor of the OBS credential strictly for one
    /// named instance from the process environment — the
    /// `--instance` path, described without its secret. See
    /// [`resolve_obs_for_instance_descriptor`].
    pub fn descriptor_for_instance(
        alias: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<ResolvedCredential, GeectlError> {
        Ok(Self::credentials_and_descriptor_for_instance(alias, default_url, instances)?.1)
    }

    /// The OBS credential strictly for one named instance
    /// paired with its descriptor, from one environment
    /// snapshot and one resolution.
    pub fn credentials_and_descriptor_for_instance(
        alias: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<(Credentials, ResolvedCredential), GeectlError> {
        let env = Self::snapshot_for_instance(alias, default_url, instances)?;
        Ok(env.stamped(resolve_obs_for_instance_with_descriptor(
            alias,
            default_url,
            instances,
            &|name| env.values.get(name).cloned(),
            &read_secret_file_production,
            &open_secret_file_production,
        )?))
    }

    /// The optional descriptor form of
    /// [`Self::descriptor_for_instance`]: `None` when the
    /// alias carries nothing.
    pub fn descriptor_for_instance_optional(
        alias: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<Option<ResolvedCredential>, GeectlError> {
        Ok(
            Self::credentials_and_descriptor_for_instance_optional(alias, default_url, instances)?
                .map(|(_, descriptor)| descriptor),
        )
    }

    /// The optional paired form of
    /// [`Self::credentials_and_descriptor_for_url`]: `None`
    /// when nothing is configured at all.
    pub fn credentials_and_descriptor_for_url_optional(
        url: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
        let env = Self::snapshot_for_url(url, instances)?;
        Ok(
            env.stamped_optional(resolve_obs_for_url_optional_with_descriptor(
                url,
                default_url,
                instances,
                &|name| env.values.get(name).cloned(),
                &read_secret_file_production,
                &open_secret_file_production,
            )?),
        )
    }

    /// The optional paired form of
    /// [`Self::credentials_and_descriptor_for_instance`]:
    /// `None` when the alias carries nothing.
    pub fn credentials_and_descriptor_for_instance_optional(
        alias: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
        let env = Self::snapshot_for_instance(alias, default_url, instances)?;
        Ok(
            env.stamped_optional(resolve_obs_for_instance_optional_with_descriptor(
                alias,
                default_url,
                instances,
                &|name| env.values.get(name).cloned(),
                &read_secret_file_production,
                &open_secret_file_production,
            )?),
        )
    }

    /// The descriptor of the OBS credential for one call
    /// from the process environment: the one
    /// mode-independent dispatch of
    /// [`Self::credentials_for_call`], described without its
    /// secret.
    pub fn descriptor_for_call(
        url: &str,
        default_url: &str,
        instance: Option<&str>,
        instances: &[(String, String)],
    ) -> Result<ResolvedCredential, GeectlError> {
        Ok(Self::credentials_and_descriptor_for_call(url, default_url, instance, instances)?.1)
    }

    /// The OBS credential for one call paired with its
    /// descriptor, from one resolution.
    pub fn credentials_and_descriptor_for_call(
        url: &str,
        default_url: &str,
        instance: Option<&str>,
        instances: &[(String, String)],
    ) -> Result<(Credentials, ResolvedCredential), GeectlError> {
        dispatch_for_call(
            instance,
            |alias| Self::credentials_and_descriptor_for_instance(alias, default_url, instances),
            || Self::credentials_and_descriptor_for_url(url, default_url, instances),
        )
    }
}

/// Gitea Bearer auth from the process environment. See
/// [`resolve_gitea_bearer`].
pub struct EnvGiteaAuth;

impl AuthProvider for EnvGiteaAuth {
    fn credentials(&self) -> Result<Credentials, GeectlError> {
        let env = snapshot_env_with_origins(&[GITEA_TOKEN_VAR, GITEA_TOKEN_FILE_VAR])?;
        resolve_gitea_bearer(
            &|name| env.values.get(name).cloned(),
            &read_secret_file_production,
        )
    }
}

impl EnvGiteaAuth {
    /// The descriptor of the plain-scope Gitea credential
    /// from the process environment: `None` when nothing is
    /// configured. See [`resolve_gitea_bearer_descriptor`].
    pub fn descriptor(&self) -> Result<Option<ResolvedCredential>, GeectlError> {
        Ok(self
            .credentials_and_descriptor()?
            .map(|(_, descriptor)| descriptor))
    }

    /// The plain-scope Gitea credential paired with its
    /// descriptor, from one environment snapshot and one
    /// resolution; `None` when nothing is configured.
    pub fn credentials_and_descriptor(
        &self,
    ) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
        let env = snapshot_env_with_origins(&[GITEA_TOKEN_VAR, GITEA_TOKEN_FILE_VAR])?;
        Ok(env.stamped_optional(resolve_gitea_bearer_with_descriptor(
            &|name| env.values.get(name).cloned(),
            &read_secret_file_production,
        )?))
    }

    /// The environment variable names a Gitea URL resolution reads:
    /// the plain token variables, plus the alias token variables
    /// when an alias matches the URL. Shared by
    /// [`Self::credentials_for_url`] and the scmsync client, so the
    /// snapshot covers the same names in both.
    pub(crate) fn snapshot_names_for_url(
        url: &str,
        instances: &[(String, String)],
    ) -> Result<Vec<String>, GeectlError> {
        let mut names: Vec<String> = vec![
            GITEA_TOKEN_VAR.to_string(),
            GITEA_TOKEN_FILE_VAR.to_string(),
        ];
        if let Some(alias) = alias_for_url(url, instances)? {
            let (token_var, token_file_var) = gitea_alias_vars(alias);
            names.push(token_var);
            names.push(token_file_var);
        }
        Ok(names)
    }

    /// Gitea Bearer auth for one Gitea URL from the process
    /// environment. See [`resolve_gitea_bearer_for_url`] for the
    /// precedence and the fail-clear rule. `default_url` is the
    /// effective configured Gitea URL — environment, then config
    /// file, then default — never the bare
    /// [`crate::config::DEFAULT_GITEA_URL`] constant when a custom
    /// URL is configured, or a custom single URL with a plain
    /// token would fail resolution. `instances` is the config
    /// file's `[instances]` table: the alias variables for the
    /// matching alias are snapshotted alongside the plain ones,
    /// so resolution sees one consistent view of the environment.
    pub fn credentials_for_url(
        url: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<Credentials, GeectlError> {
        let names = Self::snapshot_names_for_url(url, instances)?;
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let env = snapshot_env_with_origins(&refs)?;
        resolve_gitea_bearer_for_url(
            url,
            default_url,
            instances,
            &|name| env.values.get(name).cloned(),
            &read_secret_file_production,
        )
    }

    /// The optional form of [`Self::credentials_for_url`]: `None` when
    /// nothing is configured at all (see
    /// [`resolve_gitea_bearer_for_url_optional`]), for a caller
    /// that must tell absent from misconfigured. Never a
    /// credential-less read: the caller skips the arm or reports
    /// it unconfigured.
    pub fn credentials_for_url_optional(
        url: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<Option<Credentials>, GeectlError> {
        let names = Self::snapshot_names_for_url(url, instances)?;
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let env = snapshot_env_with_origins(&refs)?;
        resolve_gitea_bearer_for_url_optional(
            url,
            default_url,
            instances,
            &|name| env.values.get(name).cloned(),
            &read_secret_file_production,
        )
    }

    /// Gitea credentials for one call, from the one mode-independent
    /// resolver (see [`dispatch_for_call`]). With `--instance`,
    /// strictly the flagged alias's own variables; without it, the
    /// per-URL resolution for the call's URL. The alias variables
    /// for the matching alias are snapshotted alongside the plain
    /// ones, so resolution sees one consistent view of the
    /// environment.
    pub fn credentials_for_call(
        url: &str,
        instance: Option<&str>,
        instances: &[(String, String)],
    ) -> Result<Credentials, GeectlError> {
        dispatch_for_call(
            instance,
            |alias| Self::credentials_for_instance(alias, instances),
            || Self::credentials_for_url(url, url, instances),
        )
    }

    /// Gitea credentials strictly for one named instance from the
    /// process environment — the `--instance` path. See
    /// [`resolve_gitea_for_instance`]: only the alias's own variables
    /// resolve, and a missing token fails closed. The alias
    /// variables are snapshotted so resolution sees one consistent
    /// view of the environment.
    pub fn credentials_for_instance(
        alias: &str,
        instances: &[(String, String)],
    ) -> Result<Credentials, GeectlError> {
        let (token_var, token_file_var) = gitea_alias_vars(alias);
        let names = [token_var, token_file_var];
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let env = snapshot_env_with_origins(&refs)?;
        resolve_gitea_for_instance(
            alias,
            instances,
            &|name| env.values.get(name).cloned(),
            &read_secret_file_production,
        )
    }
    /// Gitea credentials strictly for one named instance from the
    /// process environment, when the alias carries a token at all —
    /// the `--instance` path for a token that is optional. `None`
    /// when neither alias token variable is set: an optional-arm operation
    /// proceeds without one, like the no-flag path when nothing is
    /// configured at all. A set-but-misconfigured alias token (both
    /// variables set, an unreadable token file) still fails closed,
    /// like [`Self::credentials_for_instance`], and an unknown alias fails
    /// naming the known aliases.
    pub fn credentials_for_instance_optional(
        alias: &str,
        instances: &[(String, String)],
    ) -> Result<Option<Credentials>, GeectlError> {
        let (token_var, token_file_var) = gitea_alias_vars(alias);
        let names = [token_var, token_file_var];
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let env = snapshot_env_with_origins(&refs)?;
        resolve_gitea_for_instance_optional(
            alias,
            instances,
            &|name| env.values.get(name).cloned(),
            &read_secret_file_production,
        )
    }

    /// The descriptor of the Gitea credential for one URL
    /// from the process environment, strictly: the effective
    /// scope and token source of
    /// [`Self::credentials_for_url`], no secret. See
    /// [`resolve_gitea_bearer_for_url_descriptor`].
    pub fn descriptor_for_url(
        url: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<ResolvedCredential, GeectlError> {
        Ok(Self::credentials_and_descriptor_for_url(url, default_url, instances)?.1)
    }

    /// The Gitea credential for one URL paired with its
    /// descriptor, from one environment snapshot and one
    /// resolution.
    pub fn credentials_and_descriptor_for_url(
        url: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<(Credentials, ResolvedCredential), GeectlError> {
        let names = Self::snapshot_names_for_url(url, instances)?;
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let env = snapshot_env_with_origins(&refs)?;
        Ok(env.stamped(resolve_gitea_bearer_for_url_with_descriptor(
            url,
            default_url,
            instances,
            &|name| env.values.get(name).cloned(),
            &read_secret_file_production,
        )?))
    }

    /// The optional paired form of
    /// [`Self::credentials_and_descriptor_for_url`]: `None`
    /// when nothing is configured at all.
    pub fn credentials_and_descriptor_for_url_optional(
        url: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
        let names = Self::snapshot_names_for_url(url, instances)?;
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let env = snapshot_env_with_origins(&refs)?;
        Ok(
            env.stamped_optional(resolve_gitea_bearer_for_url_optional_with_descriptor(
                url,
                default_url,
                instances,
                &|name| env.values.get(name).cloned(),
                &read_secret_file_production,
            )?),
        )
    }

    /// The optional descriptor form of
    /// [`Self::descriptor_for_url`]: `None` when nothing is
    /// configured at all.
    pub fn descriptor_for_url_optional(
        url: &str,
        default_url: &str,
        instances: &[(String, String)],
    ) -> Result<Option<ResolvedCredential>, GeectlError> {
        Ok(
            Self::credentials_and_descriptor_for_url_optional(url, default_url, instances)?
                .map(|(_, descriptor)| descriptor),
        )
    }

    /// The descriptor of the Gitea credential for one call
    /// from the process environment: the one
    /// mode-independent dispatch of
    /// [`Self::credentials_for_call`], described without its
    /// secret.
    pub fn descriptor_for_call(
        url: &str,
        instance: Option<&str>,
        instances: &[(String, String)],
    ) -> Result<ResolvedCredential, GeectlError> {
        Ok(Self::credentials_and_descriptor_for_call(url, instance, instances)?.1)
    }

    /// The Gitea credential for one call paired with its
    /// descriptor, from one resolution.
    pub fn credentials_and_descriptor_for_call(
        url: &str,
        instance: Option<&str>,
        instances: &[(String, String)],
    ) -> Result<(Credentials, ResolvedCredential), GeectlError> {
        dispatch_for_call(
            instance,
            |alias| Self::credentials_and_descriptor_for_instance(alias, instances),
            || Self::credentials_and_descriptor_for_url(url, url, instances),
        )
    }

    /// The descriptor of the Gitea credential strictly for
    /// one named instance from the process environment —
    /// the `--instance` path, described without its secret.
    /// See [`resolve_gitea_for_instance_descriptor`].
    pub fn descriptor_for_instance(
        alias: &str,
        instances: &[(String, String)],
    ) -> Result<ResolvedCredential, GeectlError> {
        Ok(Self::credentials_and_descriptor_for_instance(alias, instances)?.1)
    }

    /// The Gitea credential strictly for one named instance
    /// paired with its descriptor, from one environment
    /// snapshot and one resolution.
    pub fn credentials_and_descriptor_for_instance(
        alias: &str,
        instances: &[(String, String)],
    ) -> Result<(Credentials, ResolvedCredential), GeectlError> {
        let (token_var, token_file_var) = gitea_alias_vars(alias);
        let names = [token_var, token_file_var];
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let env = snapshot_env_with_origins(&refs)?;
        Ok(env.stamped(resolve_gitea_for_instance_with_descriptor(
            alias,
            instances,
            &|name| env.values.get(name).cloned(),
            &read_secret_file_production,
        )?))
    }

    /// The optional paired form of
    /// [`Self::credentials_and_descriptor_for_instance`]:
    /// `None` when neither alias token variable is set.
    pub fn credentials_and_descriptor_for_instance_optional(
        alias: &str,
        instances: &[(String, String)],
    ) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
        let (token_var, token_file_var) = gitea_alias_vars(alias);
        let names = [token_var, token_file_var];
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let env = snapshot_env_with_origins(&refs)?;
        Ok(
            env.stamped_optional(resolve_gitea_for_instance_optional_with_descriptor(
                alias,
                instances,
                &|name| env.values.get(name).cloned(),
                &read_secret_file_production,
            )?),
        )
    }

    /// The optional descriptor form of
    /// [`Self::descriptor_for_instance`]: `None` when neither
    /// alias token variable is set.
    pub fn descriptor_for_instance_optional(
        alias: &str,
        instances: &[(String, String)],
    ) -> Result<Option<ResolvedCredential>, GeectlError> {
        Ok(
            Self::credentials_and_descriptor_for_instance_optional(alias, instances)?
                .map(|(_, descriptor)| descriptor),
        )
    }

    /// Whether any Gitea token variable is set anywhere in the
    /// process environment — the plain variables or any configured
    /// alias's — the same absent-vs-misconfigured split as the
    /// OBS side: nothing set anywhere resolves to none; anything
    /// set anywhere means the flagged alias's absence is a
    /// misconfiguration, and the strict resolve fails closed
    /// naming the alias's variables.
    pub fn gitea_has_any_token(instances: &[(String, String)]) -> Result<bool, GeectlError> {
        let mut names = vec![
            GITEA_TOKEN_VAR.to_string(),
            GITEA_TOKEN_FILE_VAR.to_string(),
        ];
        for (alias, _) in instances {
            let (token_var, token_file_var) = gitea_alias_vars(alias);
            names.extend([token_var, token_file_var]);
        }
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        Ok(!snapshot_env(&refs)?.is_empty())
    }
}

/// Gitea SSH key from the process environment. See
/// [`resolve_gitea_ssh_key`].
pub struct GiteaSshKey;

impl AuthProvider for GiteaSshKey {
    fn credentials(&self) -> Result<Credentials, GeectlError> {
        let env = snapshot_env_with_origins(&[GITEA_SSH_KEY_VAR])?;
        resolve_gitea_ssh_key(
            &|name| env.values.get(name).cloned(),
            &open_secret_file_production,
        )
    }
}
impl GiteaSshKey {
    /// The Gitea SSH key for one named instance from the process
    /// environment — the `--instance` path. See
    /// [`resolve_gitea_ssh_key_for_instance`]: the alias's own
    /// variable wins when set, else the plain one, and a
    /// set-but-misconfigured key fails closed. The alias and plain
    /// variables are snapshotted so resolution sees one consistent
    /// view of the environment. `Credentials::None` when neither
    /// variable is set.
    pub fn credentials_for_instance(
        alias: &str,
        instances: &[(String, String)],
    ) -> Result<Credentials, GeectlError> {
        let alias_var = gitea_ssh_key_alias_vars(alias);
        let names = [alias_var.as_str(), GITEA_SSH_KEY_VAR];
        let env = snapshot_env_with_origins(&names)?;
        Ok(resolve_gitea_ssh_key_for_instance(
            alias,
            instances,
            &|name| env.values.get(name).cloned(),
            &open_secret_file_production,
        )?
        .unwrap_or(Credentials::None))
    }

    /// The descriptor of the plain-scope Gitea SSH key from
    /// the process environment: `None` when the variable is
    /// not set. See [`resolve_gitea_ssh_key_descriptor`].
    pub fn descriptor(&self) -> Result<Option<ResolvedCredential>, GeectlError> {
        Ok(self
            .credentials_and_descriptor()?
            .map(|(_, descriptor)| descriptor))
    }

    /// The plain-scope Gitea SSH key paired with its
    /// descriptor, from one environment snapshot and one
    /// resolution; `None` when the variable is not set.
    pub fn credentials_and_descriptor(
        &self,
    ) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
        let env = snapshot_env_with_origins(&[GITEA_SSH_KEY_VAR])?;
        Ok(env.stamped_optional(resolve_gitea_ssh_key_with_descriptor(
            &|name| env.values.get(name).cloned(),
            &open_secret_file_production,
        )?))
    }

    /// The descriptor of the Gitea SSH key for one named
    /// instance from the process environment — the
    /// `--instance` path, with the effective scope naming
    /// whether the alias variable or the plain fallback
    /// supplied the key. `None` when neither variable is
    /// set. See
    /// [`resolve_gitea_ssh_key_for_instance_descriptor`].
    pub fn descriptor_for_instance(
        alias: &str,
        instances: &[(String, String)],
    ) -> Result<Option<ResolvedCredential>, GeectlError> {
        Ok(
            Self::credentials_and_descriptor_for_instance(alias, instances)?
                .map(|(_, descriptor)| descriptor),
        )
    }

    /// The Gitea SSH key for one named instance paired with
    /// its descriptor, from one environment snapshot and one
    /// resolution; `None` when neither variable is set.
    pub fn credentials_and_descriptor_for_instance(
        alias: &str,
        instances: &[(String, String)],
    ) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError> {
        let alias_var = gitea_ssh_key_alias_vars(alias);
        let names = [alias_var.as_str(), GITEA_SSH_KEY_VAR];
        let env = snapshot_env_with_origins(&names)?;
        Ok(
            env.stamped_optional(resolve_gitea_ssh_key_for_instance_with_descriptor(
                alias,
                instances,
                &|name| env.values.get(name).cloned(),
                &open_secret_file_production,
            )?),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::obs::test_support::RestoreVar;

    #[test]
    fn no_auth_supplies_no_credentials() {
        let auth = NoAuth;
        assert!(matches!(auth.credentials().unwrap(), Credentials::None));
    }

    #[test]
    fn debug_output_redacts_secrets() {
        // A derived Debug would print the password and token. The
        // manual impl must never let a secret reach a log line.
        let basic = Credentials::Basic {
            username: "user".to_string(),
            password: "s3cr3t".into(),
        };
        // Exact rendering, not a substring check: a contains() check
        // passes even if the secret leaks in a field the test never
        // looks at.
        assert_eq!(
            format!("{basic:?}"),
            r#"Basic { username: "user", password: "[redacted]" }"#
        );

        let bearer = Credentials::Bearer {
            token: "tok3n".into(),
        };
        assert_eq!(format!("{bearer:?}"), r#"Bearer { token: "[redacted]" }"#);

        let key = Credentials::SshKey {
            path: PathBuf::from("/home/user/.ssh/id_ed25519"),
        };
        let rendered = format!("{key:?}");
        assert!(rendered.contains("id_ed25519"));
    }

    #[test]
    fn secret_value_debug_is_always_redacted() {
        // The wrapper is the log boundary: any holder that
        // derives Debug (options, parsed commands) prints this,
        // never the value.
        let secret = SecretValue::from("s3cr3t-marker");
        assert_eq!(format!("{secret:?}"), "[redacted]");
        assert!(!format!("{secret:?}").contains("s3cr3t-marker"));
        // Comparison does not expose: a failed assert_eq! prints
        // the redacted Debug above.
        assert_eq!(secret, "s3cr3t-marker");
        assert_ne!(secret, "other");
    }

    #[test]
    fn env_var_name_formats_as_the_name() {
        // A variable name is a diagnostic, not a secret: it
        // formats verbatim so errors can name what to set.
        let name = EnvVarName::from(OBS_PASSWORD_VAR);
        assert_eq!(format!("{name}"), OBS_PASSWORD_VAR);
        assert_eq!(name.as_str(), OBS_PASSWORD_VAR);
    }

    #[test]
    fn bearer_token_trailing_newline_is_trimmed() {
        assert_eq!(validate_bearer_token("abc123\n").unwrap(), "abc123");
        assert_eq!(validate_bearer_token("abc123\r\n").unwrap(), "abc123");
        // A trailing space is legitimate token content, not an
        // artifact: it must be preserved, not trimmed.
        assert_eq!(validate_bearer_token("abc123  ").unwrap(), "abc123  ");
    }

    #[test]
    fn bearer_token_with_control_char_is_rejected() {
        // A control character in the middle must be rejected, not
        // trimmed: it would corrupt the Authorization header.
        assert!(validate_bearer_token("abc\rdef").is_err());
        assert!(validate_bearer_token("abc\ndef").is_err());
        assert!(validate_bearer_token("").is_err());
        // Only CR/LF is trimmed, so a CR/LF-only token is empty after
        // trimming and rejected.
        assert!(validate_bearer_token("\r\n").is_err());
        // A whitespace-only token is never a real credential.
        assert!(validate_bearer_token("   ").is_err());
    }

    #[test]
    fn basic_username_with_colon_is_rejected() {
        // RFC 7617: the colon separates user-id from password.
        assert!(validate_basic("user:name", "pass").is_err());
    }

    #[test]
    fn basic_credentials_are_trimmed_and_checked() {
        let (username, password) = validate_basic("user\n", "pass\n").unwrap();
        assert_eq!(username, "user");
        assert_eq!(password, "pass");
        let (username, password) = validate_basic("user\r\n", "pass\r\n").unwrap();
        assert_eq!(username, "user");
        assert_eq!(password, "pass");
        // A trailing space is legitimate credential content.
        let (username, password) = validate_basic("user ", "pass ").unwrap();
        assert_eq!(username, "user ");
        assert_eq!(password, "pass ");
        // A whitespace-only username is never a real credential.
        assert!(validate_basic("   ", "pass").is_err());
        assert!(validate_basic("user", "pa\0ss").is_err());
        assert!(validate_basic("", "pass").is_err());
    }

    // --- Provider resolution tests (injected env/files, no real env) ---

    use std::collections::HashMap;

    fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn instances(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(alias, url)| (alias.to_string(), url.to_string()))
            .collect()
    }

    fn lookup(map: &HashMap<String, String>) -> impl Fn(&str) -> Option<String> + '_ {
        move |name| map.get(name).cloned()
    }

    fn files(pairs: &[(&str, &str)]) -> HashMap<PathBuf, String> {
        pairs
            .iter()
            .map(|(k, v)| (PathBuf::from(k), v.to_string()))
            .collect()
    }

    fn reader(map: &HashMap<PathBuf, String>) -> impl Fn(&Path) -> std::io::Result<String> + '_ {
        move |path| {
            map.get(path)
                .cloned()
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such file"))
        }
    }

    fn opener(
        map: &HashMap<PathBuf, String>,
        mode: Option<u32>,
    ) -> impl Fn(&Path) -> std::io::Result<(Option<u32>, String)> + '_ {
        move |path| {
            map.get(path)
                .cloned()
                .map(|content| (mode, content))
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such file"))
        }
    }

    fn empty_files() -> HashMap<PathBuf, String> {
        HashMap::new()
    }

    /// The resolution matrix: every entry path (per-URL
    /// general, per-URL Basic-only, `--instance`, optional)
    /// over the same credential sets must agree on scope
    /// selection, precedence and conflict refusal. Each row
    /// is (name, destination, configured default, instances,
    /// env, expected general outcome, expected Basic-only
    /// outcome) where an outcome is a credential kind or an
    /// error kind. Leaf fixes kept passing their own row
    /// while a sibling path contradicted it; this table is
    /// the contract all paths share.
    #[test]
    fn obs_resolution_matrix_agrees_across_paths() {
        const PROD: &str = "https://api.opensuse.org";
        const CUSTOM: &str = "https://obs.example.org";
        // (name, url, default, instances, env, general, basic-only)
        type Row = (
            &'static str,
            &'static str,
            &'static str,
            Vec<(String, String)>,
            Vec<(&'static str, &'static str)>,
            &'static str,
            &'static str,
        );
        let prod_alias = instances(&[("prod", PROD)]);
        let custom_alias = instances(&[("example", CUSTOM)]);
        let rows: Vec<Row> = vec![
            (
                "plain ssh",
                PROD,
                PROD,
                vec![],
                vec![
                    (OBS_USERNAME_VAR, "alice"),
                    (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
                ],
                "signature",
                "config",
            ),
            (
                "plain ssh+bearer",
                PROD,
                PROD,
                vec![],
                vec![
                    (OBS_USERNAME_VAR, "alice"),
                    (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
                    (OBS_APIKEY_VAR, "tok"),
                ],
                "signature",
                "config",
            ),
            (
                "plain bearer+basic",
                PROD,
                PROD,
                vec![],
                vec![
                    (OBS_USERNAME_VAR, "alice"),
                    (OBS_PASSWORD_VAR, "pw"),
                    (OBS_APIKEY_VAR, "tok"),
                ],
                "bearer",
                "basic",
            ),
            (
                "plain basic",
                PROD,
                PROD,
                vec![],
                vec![(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "pw")],
                "basic",
                "basic",
            ),
            (
                "plain ssh+password conflict",
                PROD,
                PROD,
                vec![],
                vec![
                    (OBS_USERNAME_VAR, "alice"),
                    (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
                    (OBS_PASSWORD_VAR, "pw"),
                ],
                "config",
                "config",
            ),
            (
                "plain username only",
                PROD,
                PROD,
                vec![],
                vec![(OBS_USERNAME_VAR, "alice")],
                "config",
                "config",
            ),
            ("nothing", PROD, PROD, vec![], vec![], "missing", "missing"),
            // Pinned production, custom default: plain belongs
            // to custom, never forwarded to production.
            (
                "pinned prod, plain basic is custom's",
                PROD,
                CUSTOM,
                vec![],
                vec![(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "pw")],
                "not-forwarded",
                "not-forwarded",
            ),
            (
                "pinned prod, plain ssh is custom's",
                PROD,
                CUSTOM,
                vec![],
                vec![
                    (OBS_USERNAME_VAR, "alice"),
                    (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
                ],
                "not-forwarded",
                "not-forwarded",
            ),
            (
                "pinned prod, prod alias ssh, plain password custom's",
                PROD,
                CUSTOM,
                prod_alias.clone(),
                vec![
                    ("GEECTL_OBS_USERNAME_PROD", "alice"),
                    ("GEECTL_OBS_SSH_KEY_PROD", TEST_FINGERPRINT),
                    (OBS_USERNAME_VAR, "bob"),
                    (OBS_PASSWORD_VAR, "pw"),
                ],
                "signature",
                "config",
            ),
            (
                "pinned prod, prod alias empty, plain basic custom's",
                PROD,
                CUSTOM,
                prod_alias.clone(),
                vec![(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "pw")],
                "not-forwarded",
                "not-forwarded",
            ),
            // Alias also default: cross-scope conflict both ways.
            (
                "alias=default ssh, plain password",
                PROD,
                PROD,
                prod_alias.clone(),
                vec![
                    ("GEECTL_OBS_USERNAME_PROD", "alice"),
                    ("GEECTL_OBS_SSH_KEY_PROD", TEST_FINGERPRINT),
                    (OBS_PASSWORD_VAR, "pw"),
                ],
                "config",
                "config",
            ),
            (
                "alias=default password, plain ssh",
                PROD,
                PROD,
                prod_alias.clone(),
                vec![
                    ("GEECTL_OBS_USERNAME_PROD", "alice"),
                    ("GEECTL_OBS_PASSWORD_PROD", "pw"),
                    (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
                ],
                "config",
                "config",
            ),
            (
                "alias=default empty, plain basic",
                PROD,
                PROD,
                prod_alias.clone(),
                vec![(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "pw")],
                "basic",
                "basic",
            ),
            (
                "alias=default bearer only, plain basic",
                PROD,
                PROD,
                prod_alias.clone(),
                vec![
                    ("GEECTL_OBS_APIKEY_PROD", "tok"),
                    (OBS_USERNAME_VAR, "alice"),
                    (OBS_PASSWORD_VAR, "pw"),
                ],
                "bearer",
                "basic",
            ),
            // Alias not default.
            (
                "alias ssh",
                CUSTOM,
                PROD,
                custom_alias.clone(),
                vec![
                    ("GEECTL_OBS_USERNAME_EXAMPLE", "alice"),
                    ("GEECTL_OBS_SSH_KEY_EXAMPLE", TEST_FINGERPRINT),
                ],
                "signature",
                "config",
            ),
            (
                "alias empty, plain basic not forwarded",
                CUSTOM,
                PROD,
                custom_alias.clone(),
                vec![(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "pw")],
                "not-forwarded",
                "not-forwarded",
            ),
            (
                "alias username only",
                CUSTOM,
                PROD,
                custom_alias.clone(),
                vec![("GEECTL_OBS_USERNAME_EXAMPLE", "alice")],
                "config",
                "config",
            ),
            (
                "no alias, other url, plain basic",
                CUSTOM,
                PROD,
                vec![],
                vec![(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "pw")],
                "not-forwarded",
                "not-forwarded",
            ),
            // File-backed SSH keys: the fingerprint rows above
            // never open a file, so they cannot see a resolver
            // classifying an unmatched destination without a
            // real opener. The matrix opener serves this key
            // file to every path.
            (
                "plain ssh file",
                PROD,
                PROD,
                vec![],
                vec![
                    (OBS_USERNAME_VAR, "alice"),
                    (OBS_SSH_KEY_VAR, "/run/secrets/obs-key"),
                ],
                "signature",
                "config",
            ),
            (
                "pinned prod, plain ssh file is custom's",
                PROD,
                CUSTOM,
                vec![],
                vec![
                    (OBS_USERNAME_VAR, "alice"),
                    (OBS_SSH_KEY_VAR, "/run/secrets/obs-key"),
                ],
                "not-forwarded",
                "not-forwarded",
            ),
            (
                "alias ssh file",
                CUSTOM,
                PROD,
                custom_alias.clone(),
                vec![
                    ("GEECTL_OBS_USERNAME_EXAMPLE", "alice"),
                    ("GEECTL_OBS_SSH_KEY_EXAMPLE", "/run/secrets/obs-key"),
                ],
                "signature",
                "config",
            ),
            (
                "alias empty, plain ssh file not forwarded",
                CUSTOM,
                PROD,
                custom_alias.clone(),
                vec![
                    (OBS_USERNAME_VAR, "alice"),
                    (OBS_SSH_KEY_VAR, "/run/secrets/obs-key"),
                ],
                "not-forwarded",
                "not-forwarded",
            ),
        ];
        fn outcome(result: &Result<Credentials, GeectlError>) -> &'static str {
            match result {
                Ok(Credentials::Signature { .. }) => "signature",
                Ok(Credentials::Bearer { .. }) => "bearer",
                Ok(Credentials::Basic { .. }) => "basic",
                Ok(_) => "other-ok",
                Err(e) => match e.kind() {
                    ErrorKind::MissingCredentials => "missing",
                    ErrorKind::CredentialsNotForwarded => "not-forwarded",
                    ErrorKind::ConfigError => "config",
                    _ => "other-err",
                },
            }
        }
        let key_files = files(&[("/run/secrets/obs-key", TEST_PRIVATE_KEY)]);
        for (name, url, default, inst, env, general, basic) in &rows {
            let map = vars(env);
            let got = resolve_obs_for_url(
                url,
                default,
                inst,
                &lookup(&map),
                &reader(&key_files),
                &opener(&key_files, Some(0o100600)),
            );
            assert_eq!(outcome(&got), *general, "general: {name}: {got:?}");
            let got = resolve_obs_basic_for_url(
                url,
                default,
                inst,
                &lookup(&map),
                &reader(&key_files),
                &opener(&key_files, Some(0o100600)),
            );
            assert_eq!(outcome(&got), *basic, "basic-only: {name}: {got:?}");
            // Optional forms agree: missing <-> None, else same.
            let opt = resolve_obs_for_url_optional(
                url,
                default,
                inst,
                &lookup(&map),
                &reader(&key_files),
                &opener(&key_files, Some(0o100600)),
            );
            match (*general, &opt) {
                ("missing", Ok(None)) => {}
                (_, Ok(Some(creds))) => {
                    assert_eq!(outcome(&Ok(creds.clone())), *general, "optional: {name}")
                }
                (_, Err(e)) => assert_eq!(
                    outcome(&Err::<Credentials, _>(e.clone())),
                    *general,
                    "optional: {name}"
                ),
                _ => panic!("optional: {name}: {opt:?}"),
            }
            // Basic-only optional agrees with Basic-only strict.
            let bopt = resolve_obs_basic_for_url_optional(
                url,
                default,
                inst,
                &lookup(&map),
                &reader(&key_files),
                &opener(&key_files, Some(0o100600)),
            );
            match (*basic, &bopt) {
                ("missing", Ok(None)) => {}
                (_, Ok(Some(creds))) => assert_eq!(
                    outcome(&Ok(creds.clone())),
                    *basic,
                    "basic optional: {name}"
                ),
                (_, Err(e)) => assert_eq!(
                    outcome(&Err::<Credentials, _>(e.clone())),
                    *basic,
                    "basic optional: {name}"
                ),
                _ => panic!("basic optional: {name}: {bopt:?}"),
            }
            // --instance strict/optional on the matching alias
            // agree with the general per-URL outcome whenever
            // an alias matches the destination.
            if let Ok(Some(alias)) = alias_for_url(url, inst) {
                let strict = resolve_obs_for_instance(
                    alias,
                    default,
                    inst,
                    &lookup(&map),
                    &reader(&key_files),
                    &opener(&key_files, Some(0o100600)),
                );
                // Alias-empty rows resolve plain per-URL but
                // refuse per-instance: the one documented
                // divergence, pinned as missing there.
                let alias_empty = !ObsScopeVars::alias(alias).any_set(&lookup(&map));
                if alias_empty {
                    assert_eq!(outcome(&strict), "missing", "instance empty: {name}");
                } else {
                    assert_eq!(outcome(&strict), *general, "instance: {name}");
                }
                let iopt = resolve_obs_for_instance_optional(
                    alias,
                    default,
                    inst,
                    &lookup(&map),
                    &reader(&key_files),
                    &opener(&key_files, Some(0o100600)),
                );
                match (&strict, &iopt) {
                    (Ok(creds), Ok(Some(got))) => assert_eq!(
                        outcome(&Ok(got.clone())),
                        outcome(&Ok(creds.clone())),
                        "instance optional: {name}"
                    ),
                    (Err(_), Ok(None)) => assert!(alias_empty, "instance optional none: {name}"),
                    (Err(e), Err(got)) => {
                        assert_eq!(got.kind(), e.kind(), "instance optional: {name}")
                    }
                    _ => panic!("instance optional: {name}: {iopt:?} vs {strict:?}"),
                }
            }
        }
    }

    /// A file-backed SSH key configured for a custom default
    /// is a configured credential for that instance: asking a
    /// Basic-only resolver for an unmatched production URL
    /// refuses to forward it (`CredentialsNotForwarded`), it
    /// does not report the valid key as unreadable. The
    /// fingerprint form cannot see this — it opens no file —
    /// so the key here is a path the opener must validate.
    /// A malformed or missing key file stays a `ConfigError`
    /// in both forms: classification validates, it does not
    /// guess from presence.
    #[test]
    fn obs_basic_only_unmatched_file_backed_ssh_key_is_not_forwarded() {
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, "/run/secrets/obs-key"),
        ]);
        // (key files served by the opener, expected kind)
        for (key_files, expected) in [
            (
                files(&[("/run/secrets/obs-key", TEST_PRIVATE_KEY)]),
                ErrorKind::CredentialsNotForwarded,
            ),
            (
                files(&[("/run/secrets/obs-key", "not a key\n")]),
                ErrorKind::ConfigError,
            ),
            (empty_files(), ErrorKind::ConfigError),
        ] {
            let err = resolve_obs_basic_for_url(
                "https://api.opensuse.org",
                "https://obs.example.org",
                &[],
                &lookup(&map),
                &reader(&empty_files()),
                &opener(&key_files, Some(0o100600)),
            )
            .unwrap_err();
            assert_eq!(err.kind(), expected, "strict: {err:?}");
            let err = resolve_obs_basic_for_url_optional(
                "https://api.opensuse.org",
                "https://obs.example.org",
                &[],
                &lookup(&map),
                &reader(&empty_files()),
                &opener(&key_files, Some(0o100600)),
            )
            .unwrap_err();
            assert_eq!(err.kind(), expected, "optional: {err:?}");
            // The general resolver classifies the same input
            // the same way.
            let err = resolve_obs_for_url(
                "https://api.opensuse.org",
                "https://obs.example.org",
                &[],
                &lookup(&map),
                &reader(&empty_files()),
                &opener(&key_files, Some(0o100600)),
            )
            .unwrap_err();
            assert_eq!(err.kind(), expected, "general: {err:?}");
        }
    }

    #[test]
    fn same_api_url_matches_spelling_variants() {
        // The spelling does not matter: the default port and the
        // case of the host are the same instance.
        assert!(same_api_url("https://api.example.org", "https://api.example.org:443").unwrap());
        assert!(same_api_url("https://API.EXAMPLE.ORG", "https://api.example.org").unwrap());
        // A different scheme is a different instance even on the
        // same host and port: http and https never share credentials.
        assert!(!same_api_url("http://api.example.org", "https://api.example.org").unwrap());
        assert!(!same_api_url("http://api.example.org:443", "https://api.example.org").unwrap());
        // A different host or a different effective port is a
        // different instance.
        assert!(!same_api_url("https://build.example.org", "https://api.example.org").unwrap());
        assert!(!same_api_url("https://api.example.org:8443", "https://api.example.org").unwrap());
        assert!(!same_api_url("http://127.0.0.1:3001", "http://127.0.0.1:80").unwrap());
        // IPv6 hosts compare without their brackets.
        assert!(same_api_url("https://[::1]", "https://[::1]:443").unwrap());
        assert!(!same_api_url("https://[::1]", "https://[::2]").unwrap());
    }

    #[test]
    fn same_api_url_rejects_invalid_bracketed_hosts() {
        // `[example.org]` is not an IPv6 literal —
        // the brackets must not be stripped to read it as host
        // `example.org`, or it would compare equal to the
        // unbracketed URL and share its credentials.
        for bad in ["https://[example.org]", "https://[example.org]:443"] {
            let err = same_api_url(bad, "https://example.org").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        // The lenient fallback stays open for its one intended
        // case: a host carrying a control character still splits,
        // so the credential-guidance flow round-trips it.
        assert!(
            same_api_url("http://127.0.0.1\u{1}x:3000", "http://127.0.0.1\u{1}x:3000").unwrap()
        );
    }

    #[test]
    fn same_api_url_rejects_backslash_in_authority() {
        // The `url` crate normalizes a backslash in a
        // special-scheme URL to a slash, so
        // https://example.org\other would read as host example.org
        // and compare equal to https://example.org, sharing its
        // credentials. The raw authority must not contain one.
        for bad in [
            "https://example.org\\other",
            "https://example.org\\",
            "https://\\example.org",
        ] {
            let err = same_api_url(bad, "https://example.org").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
        // A backslash after the authority is path text, not the
        // authority: the host still compares, and the path is not
        // part of the comparison.
        assert!(same_api_url("https://example.org/a\\b", "https://example.org").unwrap());
    }

    #[test]
    fn same_api_url_rejects_whatwg_ignored_characters_in_authority() {
        // Tab, newline, and carriage return
        // are removed anywhere by the `url` crate, and leading /
        // trailing C0 controls and spaces are trimmed, so
        // https://exa\tmple.org would read as host example.org and
        // compare equal to https://example.org — the same
        // normalization gap as the backslash. The raw authority
        // must not contain them.
        for bad in [
            "https://exa\tmple.org",
            "https://exa\nmple.org",
            "https://exa\rmple.org",
            "https://example.org:44\t3",
            "https://example.org ",
            "https://\u{1}example.org",
        ] {
            let err = same_api_url(bad, "https://example.org").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{bad:?}");
        }
        // A control character elsewhere in the authority still
        // takes the lenient split (pinned by the pre-existing
        // test): only tab/LF/CR are removed anywhere.
        assert!(
            same_api_url("http://127.0.0.1\u{1}x:3000", "http://127.0.0.1\u{1}x:3000").unwrap()
        );
    }

    #[test]
    fn same_api_url_rejects_whatwg_ignored_characters_in_scheme() {
        // Tab, newline, and carriage return are removed
        // anywhere by the `url` crate, so `ht\ttps://example.org`
        // would parse with scheme `https` and compare equal to
        // `https://example.org`, sharing its credentials — the same
        // normalization gap as the authority. The raw scheme is
        // checked before parsing.
        for bad in [
            "ht\ttps://example.org",
            "ht\ntps://example.org",
            "ht\rtps://example.org",
            "htt\tps://example.org",
            "https\t://example.org",
        ] {
            let err = same_api_url(bad, "https://example.org").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{bad:?}");
        }
        // Mixed-case HTTP(S) still names the same instance.
        assert!(same_api_url("HTTPS://api.example.org", "https://api.example.org").unwrap());
        assert!(same_api_url("Http://api.example.org", "http://api.example.org").unwrap());
        assert!(same_api_url("hTTpS://API.EXAMPLE.ORG", "https://api.example.org").unwrap());
    }

    #[test]
    fn same_api_url_rejects_malformed_urls() {
        for bad in [
            "notaurl",
            "ftp://api.opensuse.org",
            "ftp://user:secret@api.opensuse.org",
            "https://",
            "https://user:secret@api.opensuse.org",
            "https://user:secret%40api.opensuse.org",
            "https://user%3Asecret%2540api.opensuse.org",
            "https://api.opensuse.org:0",
            "https://api.opensuse.org:notaport",
            "https://[example.org]",
            "https://[::1]extra",
            "https://[::1",
            "https://api.opensuse.org?x=1",
            "https://api.opensuse.org#frag",
            "https://api.opensuse.org/path?x=1",
            "https:host",
            "https:///host",
            "https://host:",
            "https://api.opensuse.org:",
        ] {
            let err = same_api_url(bad, "https://api.opensuse.org").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(!err.context.contains("secret"));
        }
    }

    #[test]
    fn alias_for_url_matches_under_same_api_url() {
        let table = instances(&[("example", "https://api.example.org")]);
        // The spelling does not matter: the default port and the
        // case of the host are the same instance.
        assert_eq!(
            alias_for_url("https://api.example.org:443", &table).unwrap(),
            Some("example")
        );
        assert_eq!(
            alias_for_url("https://API.EXAMPLE.ORG", &table).unwrap(),
            Some("example")
        );
        // A different scheme or host is a different instance.
        assert_eq!(
            alias_for_url("http://api.example.org", &table).unwrap(),
            None
        );
        assert_eq!(
            alias_for_url("https://build.opensuse.org", &table).unwrap(),
            None
        );
        // Two aliases for one URL: the first in alias order wins.
        let table = instances(&[
            ("alpha", "https://api.example.org"),
            ("beta", "https://api.example.org"),
        ]);
        assert_eq!(
            alias_for_url("https://api.example.org", &table).unwrap(),
            Some("alpha")
        );
    }

    #[test]
    fn alias_for_url_skips_a_malformed_entry() {
        // One bad `[instances]` entry never poisons the lookup for
        // the others: it matches nothing, and a later entry still
        // matches. A query or fragment in the entry is refused at
        // this read boundary too: the URL would otherwise ride
        // along into every request built from the base.
        let table = instances(&[
            ("broken", "notaurl"),
            ("query", "https://api.example.org?x=1"),
            ("example", "https://api.example.org"),
        ]);
        assert_eq!(
            alias_for_url("https://api.example.org", &table).unwrap(),
            Some("example")
        );
        // A malformed lookup URL is still the caller's error.
        assert_eq!(
            alias_for_url("notaurl", &table).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            alias_for_url("https://api.example.org?x=1", &table)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }

    #[test]
    fn gitea_alias_vars_uppercase_the_alias_as_written() {
        assert_eq!(
            gitea_alias_vars("MyInstance"),
            (
                "GEECTL_GITEA_TOKEN_MYINSTANCE".to_string(),
                "GEECTL_GITEA_TOKEN_FILE_MYINSTANCE".to_string(),
            )
        );
    }

    #[test]
    fn gitea_alias_vars_win_over_plain_vars_for_their_url() {
        let map = vars(&[
            (GITEA_TOKEN_VAR, "plain-token"),
            ("GEECTL_GITEA_TOKEN_EXAMPLE", "target-token"),
        ]);
        let creds = resolve_gitea_bearer_for_url(
            "https://gitea.example.org",
            "https://src.opensuse.org",
            &instances(&[("example", "https://gitea.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Bearer { ref token } if token == "target-token"));
    }

    #[test]
    fn instance_flag_resolves_the_alias_gitea_token() {
        let map = vars(&[("GEECTL_GITEA_TOKEN_EXAMPLE", "alias-token")]);
        let creds = resolve_gitea_for_instance(
            "example",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Bearer { ref token } if token == "alias-token"));
    }

    #[test]
    fn instance_flag_never_borrows_another_instances_gitea_keys() {
        let map = vars(&[
            (GITEA_TOKEN_VAR, "plain-token"),
            ("GEECTL_GITEA_TOKEN_OTHER", "other-token"),
        ]);
        let err = resolve_gitea_for_instance(
            "example",
            &instances(&[
                ("example", "https://api.example.org"),
                ("other", "https://other.example.org"),
            ]),
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(err.context.contains("GEECTL_GITEA_TOKEN_EXAMPLE"));
    }

    #[test]
    fn instance_flag_with_no_gitea_token_fails_closed() {
        let map = vars(&[]);
        let err = resolve_gitea_for_instance(
            "example",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(err.context.contains("GEECTL_GITEA_TOKEN_EXAMPLE"));
    }

    #[test]
    fn instance_flag_unknown_alias_names_the_known_aliases_for_gitea() {
        let map = vars(&[]);
        let err = resolve_gitea_for_instance(
            "missing",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("missing"));
        assert!(err.context.contains("example"));
    }
    #[test]
    fn optional_instance_token_is_none_when_the_alias_sets_nothing() {
        // The optional-arm form: neither alias variable set
        // reads as no token, even with a plain token configured —
        // the plain token belongs to the default instance and is
        // never borrowed for the flagged alias.
        let map = vars(&[(GITEA_TOKEN_VAR, "plain-token")]);
        let creds = resolve_gitea_for_instance_optional(
            "example",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap();
        assert!(creds.is_none());
    }

    #[test]
    fn optional_instance_token_resolves_the_alias_token_when_set() {
        let map = vars(&[("GEECTL_GITEA_TOKEN_EXAMPLE", "alias-token")]);
        let creds = resolve_gitea_for_instance_optional(
            "example",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap();
        assert!(matches!(creds, Some(Credentials::Bearer { ref token }) if token == "alias-token"));
    }

    #[test]
    fn optional_instance_token_fails_closed_on_a_misconfigured_alias() {
        // Both alias variables set is a misconfiguration, not an
        // absence: the optional form fails like the strict one.
        let map = vars(&[
            ("GEECTL_GITEA_TOKEN_EXAMPLE", "alias-token"),
            ("GEECTL_GITEA_TOKEN_FILE_EXAMPLE", "/tmp/token"),
        ]);
        let err = resolve_gitea_for_instance_optional(
            "example",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("GEECTL_GITEA_TOKEN_EXAMPLE"));
    }

    #[test]
    fn gitea_alias_token_from_file_is_read() {
        let map = vars(&[(
            "GEECTL_GITEA_TOKEN_FILE_EXAMPLE",
            "/run/secrets/gitea-token",
        )]);
        let files = files(&[("/run/secrets/gitea-token", "file-token\n")]);
        let creds = resolve_gitea_bearer_for_url(
            "https://gitea.example.org",
            "https://src.opensuse.org",
            &instances(&[("example", "https://gitea.example.org")]),
            &lookup(&map),
            &reader(&files),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Bearer { ref token } if token == "file-token"));
    }

    #[test]
    fn gitea_alias_both_token_sources_is_config_error() {
        let map = vars(&[
            ("GEECTL_GITEA_TOKEN_EXAMPLE", "a"),
            (
                "GEECTL_GITEA_TOKEN_FILE_EXAMPLE",
                "/run/secrets/gitea-token",
            ),
        ]);
        let err = resolve_gitea_bearer_for_url(
            "https://gitea.example.org",
            "https://src.opensuse.org",
            &instances(&[("example", "https://gitea.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("GEECTL_GITEA_TOKEN_EXAMPLE"));
        assert!(err.context.contains("GEECTL_GITEA_TOKEN_FILE_EXAMPLE"));
    }

    #[test]
    fn gitea_default_url_falls_back_to_plain_vars() {
        let map = vars(&[(GITEA_TOKEN_VAR, "plain-token")]);
        let creds = resolve_gitea_bearer_for_url(
            "https://src.opensuse.org",
            "https://src.opensuse.org",
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Bearer { ref token } if token == "plain-token"));
        // The same instance spelled with its default port still
        // takes the plain variables.
        let creds = resolve_gitea_bearer_for_url(
            "https://src.opensuse.org:443",
            "https://src.opensuse.org",
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Bearer { .. }));
    }

    #[test]
    fn gitea_alias_defined_but_unset_with_plain_vars_configured_names_the_alias_vars() {
        let map = vars(&[(GITEA_TOKEN_VAR, "plain-token")]);
        let err = resolve_gitea_bearer_for_url(
            "https://gitea.example.org",
            "https://src.opensuse.org",
            &instances(&[("example", "https://gitea.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialsNotForwarded);
        assert!(
            err.context.contains("GEECTL_GITEA_TOKEN_EXAMPLE"),
            "alias token var name missing from the error"
        );
        // The default's credentials never leak into the message.
        assert!(!err.context.contains("plain-token"));
    }

    #[test]
    fn gitea_other_url_with_no_alias_names_the_instances_entry() {
        let map = vars(&[(GITEA_TOKEN_VAR, "plain-token")]);
        let err = resolve_gitea_bearer_for_url(
            "https://gitea.example.org",
            "https://src.opensuse.org",
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialsNotForwarded);
        assert!(
            err.context.contains("[instances]"),
            "instances entry missing from the error"
        );
        assert!(
            err.context.contains("https://gitea.example.org"),
            "URL missing from the error"
        );
        assert!(!err.context.contains("plain-token"));
    }

    #[test]
    fn gitea_unmatched_url_with_nothing_configured_refuses_and_optional_is_none() {
        // Nothing configured anywhere: a second instance with no
        // token refuses with MissingCredentials naming the
        // [instances] entry to add — everything authenticated,
        // reads included. The optional form reads absent.
        let map = vars(&[]);
        let err = resolve_gitea_bearer_for_url(
            "https://gitea.example.org",
            "https://src.opensuse.org",
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(err.context.contains("[instances]"));
        let creds = resolve_gitea_bearer_for_url_optional(
            "https://gitea.example.org",
            "https://src.opensuse.org",
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap();
        assert!(creds.is_none());
    }

    /// The TOML string literal at the start of `text`: from the
    /// opening quote to its closing quote. A basic string (`"`)
    /// skips backslash escapes; a literal string (`'`, which the
    /// serializer uses when the value contains `"`) has none —
    /// so a `)` inside the value cannot truncate it either way.
    fn toml_string_literal(text: &str) -> &str {
        let bytes = text.as_bytes();
        let quote = *bytes.first().expect("empty TOML string literal");
        assert!(quote == b'"' || quote == b'\'');
        let mut index = 1;
        while index < bytes.len() {
            match bytes[index] {
                b'\\' if quote == b'"' => index += 2,
                b if b == quote => return &text[..=index],
                _ => index += 1,
            }
        }
        panic!("unterminated TOML string literal");
    }

    #[test]
    fn gitea_no_alias_guidance_example_is_valid_toml() {
        // The example must parse as TOML and round-trip the URL —
        // including a control character, which `Debug` would render
        // as `\u{...}` (not valid TOML), and a quote, which the
        // serializer renders as a literal string.
        for url in [
            "http://127.0.0.1\u{1}x:3000",
            "http://127.0.0.1\"x:3000",
            "http://127.0.0.1)x:3000",
        ] {
            let map = vars(&[(GITEA_TOKEN_VAR, "plain-token")]);
            let err = resolve_gitea_bearer_for_url(
                url,
                "https://src.opensuse.org",
                &instances(&[]),
                &lookup(&map),
                &reader(&empty_files()),
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::CredentialsNotForwarded);
            let example = toml_string_literal(
                err.context
                    .split("myinstance = ")
                    .nth(1)
                    .expect("guidance example missing"),
            );
            let doc: toml::Table = format!("myinstance = {example}").parse().unwrap();
            assert_eq!(doc["myinstance"].as_str(), Some(url));
        }
    }

    #[test]
    fn obs_basic_resolves_from_env() {
        let map = vars(&[(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "s3cr3t")]);
        let creds = resolve_obs_basic(&lookup(&map), &reader(&empty_files())).unwrap();
        assert!(
            matches!(creds, Credentials::Basic { ref username, ref password }
            if username == "alice" && password == "s3cr3t")
        );
    }

    #[test]
    fn obs_basic_resolves_password_from_file() {
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_PASSWORD_FILE_VAR, "/run/secrets/obs-password"),
        ]);
        let files = files(&[("/run/secrets/obs-password", "file-secret\n")]);
        let creds = resolve_obs_basic(&lookup(&map), &reader(&files)).unwrap();
        // The trailing newline in the file is an artifact, not the secret.
        assert!(
            matches!(creds, Credentials::Basic { ref username, ref password }
            if username == "alice" && password == "file-secret")
        );
    }

    #[test]
    fn obs_basic_unconfigured_is_none() {
        let map = vars(&[]);
        let creds = resolve_obs_basic(&lookup(&map), &reader(&empty_files())).unwrap();
        assert!(matches!(creds, Credentials::None));
    }

    #[test]
    fn obs_basic_both_password_sources_is_config_error() {
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_PASSWORD_VAR, "a"),
            (OBS_PASSWORD_FILE_VAR, "/run/secrets/obs-password"),
        ]);
        let err = resolve_obs_basic(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(OBS_PASSWORD_VAR));
        assert!(err.context.contains(OBS_PASSWORD_FILE_VAR));
    }

    #[test]
    fn obs_basic_username_without_password_is_config_error() {
        let map = vars(&[(OBS_USERNAME_VAR, "alice")]);
        let err = resolve_obs_basic(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(OBS_USERNAME_VAR));
    }

    #[test]
    fn obs_basic_password_without_username_is_config_error() {
        let map = vars(&[(OBS_PASSWORD_VAR, "s3cr3t")]);
        let err = resolve_obs_basic(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(OBS_USERNAME_VAR));
    }

    #[test]
    fn obs_basic_malformed_value_is_config_error_naming_the_source() {
        // A colon in the username fails validation; the provider reports
        // it as a config error naming the variable, not an auth failure
        // at the first request — and never the value.
        let map = vars(&[(OBS_USERNAME_VAR, "al:ice"), (OBS_PASSWORD_VAR, "s3cr3t")]);
        let err = resolve_obs_basic(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(OBS_USERNAME_VAR));
        assert!(!err.context.contains("al:ice"));
        assert!(!err.context.contains("s3cr3t"));
    }

    #[test]
    fn obs_basic_malformed_password_names_the_password_source() {
        // A bad password must be attributed to the password variable,
        // not the username variable (the pair's first var).
        let map = vars(&[(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "   ")]);
        let err = resolve_obs_basic(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(OBS_PASSWORD_VAR));
        assert!(!err.context.contains(OBS_USERNAME_VAR));
        assert!(!err.context.contains("alice"));
        // From a file, the file variable is named instead.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_PASSWORD_FILE_VAR, "/run/secrets/obs-password"),
        ]);
        let files = files(&[("/run/secrets/obs-password", "   ")]);
        let err = resolve_obs_basic(&lookup(&map), &reader(&files)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        // The file variable is named. (The plain password variable
        // name is a prefix of the file variable name, so a negative
        // contains-check for it is meaningless here.)
        assert!(err.context.contains(OBS_PASSWORD_FILE_VAR));
    }

    #[test]
    fn obs_basic_unreadable_password_file_is_config_error() {
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_PASSWORD_FILE_VAR, "/run/secrets/missing"),
        ]);
        let err = resolve_obs_basic(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("/run/secrets/missing"));
    }

    #[test]
    fn gitea_bearer_resolves_from_env() {
        let map = vars(&[(GITEA_TOKEN_VAR, "tok3n")]);
        let creds = resolve_gitea_bearer(&lookup(&map), &reader(&empty_files())).unwrap();
        assert!(matches!(creds, Credentials::Bearer { ref token } if token == "tok3n"));
    }

    #[test]
    fn gitea_bearer_resolves_token_from_file() {
        let map = vars(&[(GITEA_TOKEN_FILE_VAR, "/run/secrets/gitea-token")]);
        let files = files(&[("/run/secrets/gitea-token", "file-token\r\n")]);
        let creds = resolve_gitea_bearer(&lookup(&map), &reader(&files)).unwrap();
        assert!(matches!(creds, Credentials::Bearer { ref token } if token == "file-token"));
    }

    #[test]
    fn gitea_bearer_unconfigured_is_none() {
        let map = vars(&[]);
        let creds = resolve_gitea_bearer(&lookup(&map), &reader(&empty_files())).unwrap();
        assert!(matches!(creds, Credentials::None));
    }

    #[test]
    fn gitea_bearer_both_token_sources_is_config_error() {
        let map = vars(&[
            (GITEA_TOKEN_VAR, "a"),
            (GITEA_TOKEN_FILE_VAR, "/run/secrets/gitea-token"),
        ]);
        let err = resolve_gitea_bearer(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(GITEA_TOKEN_VAR));
    }

    #[test]
    fn gitea_bearer_empty_token_is_config_error() {
        let map = vars(&[(GITEA_TOKEN_VAR, "   ")]);
        let err = resolve_gitea_bearer(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(GITEA_TOKEN_VAR));
        assert!(!err.context.contains("tok3n"));
    }

    #[test]
    fn gitea_bearer_unreadable_token_file_is_config_error() {
        let map = vars(&[(GITEA_TOKEN_FILE_VAR, "/run/secrets/missing")]);
        let err = resolve_gitea_bearer(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("/run/secrets/missing"));
    }

    #[test]
    fn scm_token_resolves_from_env() {
        let map = vars(&[(SCM_TOKEN_VAR, "ghp_scm_pat")]);
        let token = resolve_scm_token(&lookup(&map), &reader(&empty_files())).unwrap();
        assert_eq!(token.as_ref().map(|t| t.expose()), Some("ghp_scm_pat"));
    }

    #[test]
    fn scm_token_resolves_from_file_and_trims_newline() {
        let map = vars(&[(SCM_TOKEN_FILE_VAR, "/run/secrets/scm-token")]);
        let files = files(&[("/run/secrets/scm-token", "ghp_file_pat\r\n")]);
        let token = resolve_scm_token(&lookup(&map), &reader(&files)).unwrap();
        assert_eq!(token.as_ref().map(|t| t.expose()), Some("ghp_file_pat"));
    }

    #[test]
    fn scm_token_unconfigured_is_none() {
        let map = vars(&[]);
        let token = resolve_scm_token(&lookup(&map), &reader(&empty_files())).unwrap();
        assert_eq!(token, None);
    }

    #[test]
    fn scm_token_both_sources_is_config_error() {
        let map = vars(&[
            (SCM_TOKEN_VAR, "a"),
            (SCM_TOKEN_FILE_VAR, "/run/secrets/scm-token"),
        ]);
        let err = resolve_scm_token(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(SCM_TOKEN_VAR));
    }

    #[test]
    fn scm_token_whitespace_only_is_config_error() {
        let map = vars(&[(SCM_TOKEN_VAR, "   ")]);
        let err = resolve_scm_token(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(SCM_TOKEN_VAR));
    }

    #[test]
    fn scm_token_unreadable_file_is_config_error() {
        let map = vars(&[(SCM_TOKEN_FILE_VAR, "/run/secrets/missing")]);
        let err = resolve_scm_token(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("/run/secrets/missing"));
    }

    #[test]
    fn obs_bearer_resolves_from_env() {
        let map = vars(&[(OBS_APIKEY_VAR, "tok3n")]);
        let creds = resolve_obs_bearer(&lookup(&map), &reader(&empty_files())).unwrap();
        assert!(matches!(creds, Credentials::Bearer { ref token } if token == "tok3n"));
    }

    #[test]
    fn obs_bearer_resolves_token_from_file() {
        let map = vars(&[(OBS_APIKEY_FILE_VAR, "/run/secrets/obs-token")]);
        let files = files(&[("/run/secrets/obs-token", "file-token\r\n")]);
        let creds = resolve_obs_bearer(&lookup(&map), &reader(&files)).unwrap();
        assert!(matches!(creds, Credentials::Bearer { ref token } if token == "file-token"));
    }

    #[test]
    fn obs_bearer_unconfigured_is_none() {
        let map = vars(&[]);
        let creds = resolve_obs_bearer(&lookup(&map), &reader(&empty_files())).unwrap();
        assert!(matches!(creds, Credentials::None));
    }

    #[test]
    fn obs_bearer_both_token_sources_is_config_error() {
        let map = vars(&[
            (OBS_APIKEY_VAR, "a"),
            (OBS_APIKEY_FILE_VAR, "/run/secrets/obs-token"),
        ]);
        let err = resolve_obs_bearer(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(OBS_APIKEY_VAR));
    }

    #[test]
    fn obs_bearer_empty_token_is_config_error() {
        let map = vars(&[(OBS_APIKEY_VAR, "   ")]);
        let err = resolve_obs_bearer(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(OBS_APIKEY_VAR));
    }

    #[test]
    fn obs_bearer_unreadable_token_file_is_config_error() {
        let map = vars(&[(OBS_APIKEY_FILE_VAR, "/run/secrets/missing")]);
        let err = resolve_obs_bearer(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("/run/secrets/missing"));
    }

    #[test]
    fn basic_empty_password_is_rejected() {
        // An empty password is never a real credential: fail fast here
        // instead of sending "user:" and getting a 401 at the first
        // request.
        assert!(validate_basic("user", "").is_err());
        assert!(validate_basic("user", "\n").is_err());
        assert!(validate_basic("user", "   ").is_err());
        // A password with real content and a trailing space is fine.
        assert!(validate_basic("user", "pass ").is_ok());
    }

    const SSH_KEY_PEM: &str =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
    const SSH_KEY_PATH: &str = "/home/user/.ssh/id_ed25519";

    #[test]
    fn gitea_ssh_key_resolves_a_valid_key() {
        let map = vars(&[(GITEA_SSH_KEY_VAR, SSH_KEY_PATH)]);
        let files = files(&[(SSH_KEY_PATH, SSH_KEY_PEM)]);
        let creds = resolve_gitea_ssh_key(&lookup(&map), &opener(&files, Some(0o100600))).unwrap();
        assert!(
            matches!(creds, Credentials::SshKey { ref path } if path == Path::new(SSH_KEY_PATH))
        );
    }
    const SSH_KEY_ALIAS_PATH: &str = "/home/user/.ssh/id_example";

    fn ssh_key_instances() -> Vec<(String, String)> {
        instances(&[("example", "https://gitea.example.org")])
    }

    #[test]
    fn gitea_ssh_key_alias_var_wins_over_the_plain_key() {
        let alias_var = gitea_ssh_key_alias_vars("example");
        let map = vars(&[
            (alias_var.as_str(), SSH_KEY_ALIAS_PATH),
            (GITEA_SSH_KEY_VAR, SSH_KEY_PATH),
        ]);
        let files = files(&[
            (SSH_KEY_ALIAS_PATH, SSH_KEY_PEM),
            (SSH_KEY_PATH, SSH_KEY_PEM),
        ]);
        let creds = resolve_gitea_ssh_key_for_instance(
            "example",
            &ssh_key_instances(),
            &lookup(&map),
            &opener(&files, Some(0o100600)),
        )
        .unwrap();
        assert!(
            matches!(creds, Some(Credentials::SshKey { ref path }) if path == Path::new(SSH_KEY_ALIAS_PATH))
        );
    }

    #[test]
    fn gitea_ssh_key_alias_falls_back_to_the_plain_key() {
        let map = vars(&[(GITEA_SSH_KEY_VAR, SSH_KEY_PATH)]);
        let files = files(&[(SSH_KEY_PATH, SSH_KEY_PEM)]);
        let creds = resolve_gitea_ssh_key_for_instance(
            "example",
            &ssh_key_instances(),
            &lookup(&map),
            &opener(&files, Some(0o100600)),
        )
        .unwrap();
        assert!(
            matches!(creds, Some(Credentials::SshKey { ref path }) if path == Path::new(SSH_KEY_PATH))
        );
    }

    #[test]
    fn gitea_ssh_key_for_instance_unconfigured_is_none() {
        let map = vars(&[]);
        let creds = resolve_gitea_ssh_key_for_instance(
            "example",
            &ssh_key_instances(),
            &lookup(&map),
            &opener(&empty_files(), None),
        )
        .unwrap();
        assert!(creds.is_none());
    }

    #[test]
    fn gitea_ssh_key_alias_misconfigured_fails_closed() {
        // A group-readable alias key fails naming the alias path —
        // it never falls back to the valid plain key.
        let alias_var = gitea_ssh_key_alias_vars("example");
        let map = vars(&[
            (alias_var.as_str(), SSH_KEY_ALIAS_PATH),
            (GITEA_SSH_KEY_VAR, SSH_KEY_PATH),
        ]);
        let files = files(&[
            (SSH_KEY_ALIAS_PATH, SSH_KEY_PEM),
            (SSH_KEY_PATH, SSH_KEY_PEM),
        ]);
        let err = resolve_gitea_ssh_key_for_instance(
            "example",
            &ssh_key_instances(),
            &lookup(&map),
            &opener(&files, Some(0o100644)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(SSH_KEY_ALIAS_PATH));
        assert!(!err.context.contains(SSH_KEY_PATH));
    }

    #[test]
    fn gitea_ssh_key_unknown_alias_names_the_known_aliases() {
        let map = vars(&[(GITEA_SSH_KEY_VAR, SSH_KEY_PATH)]);
        let files = files(&[(SSH_KEY_PATH, SSH_KEY_PEM)]);
        let err = resolve_gitea_ssh_key_for_instance(
            "other",
            &ssh_key_instances(),
            &lookup(&map),
            &opener(&files, Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("other"));
        assert!(err.context.contains("example"));
    }

    #[test]
    fn gitea_ssh_key_unconfigured_is_none() {
        let map = vars(&[]);
        let creds = resolve_gitea_ssh_key(&lookup(&map), &opener(&empty_files(), None)).unwrap();
        assert!(matches!(creds, Credentials::None));
    }

    #[test]
    fn gitea_ssh_key_group_readable_is_config_error() {
        let map = vars(&[(GITEA_SSH_KEY_VAR, SSH_KEY_PATH)]);
        let files = files(&[(SSH_KEY_PATH, SSH_KEY_PEM)]);
        let err =
            resolve_gitea_ssh_key(&lookup(&map), &opener(&files, Some(0o100644))).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(SSH_KEY_PATH));
        assert!(err.context.contains("chmod 600"));
    }

    #[test]
    fn gitea_ssh_key_owner_read_only_is_accepted() {
        let map = vars(&[(GITEA_SSH_KEY_VAR, SSH_KEY_PATH)]);
        let files = files(&[(SSH_KEY_PATH, SSH_KEY_PEM)]);
        let creds = resolve_gitea_ssh_key(&lookup(&map), &opener(&files, Some(0o100400))).unwrap();
        assert!(matches!(creds, Credentials::SshKey { .. }));
    }

    #[test]
    fn gitea_ssh_key_non_pem_content_is_config_error() {
        // A public key (or any non-key file) passed as a private key is
        // a misconfiguration, not a key.
        let map = vars(&[(GITEA_SSH_KEY_VAR, SSH_KEY_PATH)]);
        let files = files(&[(SSH_KEY_PATH, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 user@host\n")]);
        let err =
            resolve_gitea_ssh_key(&lookup(&map), &opener(&files, Some(0o100600))).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(SSH_KEY_PATH));
    }

    #[test]
    fn gitea_ssh_key_unreadable_file_is_config_error() {
        let map = vars(&[(GITEA_SSH_KEY_VAR, SSH_KEY_PATH)]);
        let err = resolve_gitea_ssh_key(&lookup(&map), &opener(&empty_files(), None)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(SSH_KEY_PATH));
    }

    #[test]
    fn gitea_ssh_key_without_unix_mode_skips_the_permission_check() {
        // On a platform without unix modes there is nothing to check.
        let map = vars(&[(GITEA_SSH_KEY_VAR, SSH_KEY_PATH)]);
        let files = files(&[(SSH_KEY_PATH, SSH_KEY_PEM)]);
        let creds = resolve_gitea_ssh_key(&lookup(&map), &opener(&files, None)).unwrap();
        assert!(matches!(creds, Credentials::SshKey { .. }));
    }

    #[test]
    fn gitea_token_from_file_error_names_the_file_variable() {
        // A malformed token from the file must name the file
        // variable, not the env variable it never came from.
        let map = vars(&[(GITEA_TOKEN_FILE_VAR, "/run/secrets/gitea-token")]);
        let files = files(&[("/run/secrets/gitea-token", "   \n")]);
        let err = resolve_gitea_bearer(&lookup(&map), &reader(&files)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        // The error names the file variable as the source — the
        // context starts with it (config_error formats
        // "{source}: ..."). A whitespace-only token is rejected by
        // validate_bearer_token.
        assert!(err.context.starts_with(GITEA_TOKEN_FILE_VAR));
    }

    #[test]
    fn gitea_ssh_key_symlink_is_rejected() {
        // A symlink is not the key itself: its target can change
        // under us. The mode of a symlink is 0o120777.
        let map = vars(&[(GITEA_SSH_KEY_VAR, SSH_KEY_PATH)]);
        let files = files(&[(SSH_KEY_PATH, SSH_KEY_PEM)]);
        let err =
            resolve_gitea_ssh_key(&lookup(&map), &opener(&files, Some(0o120777))).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("not a regular file"));
    }

    #[test]
    fn gitea_ssh_key_mode_diagnostic_shows_permission_bits_only() {
        // The diagnostic must show the permission bits (644), not
        // the full mode including the file-type bits (100644).
        let map = vars(&[(GITEA_SSH_KEY_VAR, SSH_KEY_PATH)]);
        let files = files(&[(SSH_KEY_PATH, SSH_KEY_PEM)]);
        let err =
            resolve_gitea_ssh_key(&lookup(&map), &opener(&files, Some(0o100644))).unwrap_err();
        assert!(err.context.contains("mode 644"));
        assert!(!err.context.contains("100644"));
    }

    #[test]
    fn gitea_ssh_key_pem_with_bom_and_leading_space_is_accepted() {
        let map = vars(&[(GITEA_SSH_KEY_VAR, SSH_KEY_PATH)]);
        let files = files(&[(SSH_KEY_PATH, &format!("\u{feff}  \n{SSH_KEY_PEM}"))]);
        let creds = resolve_gitea_ssh_key(&lookup(&map), &opener(&files, Some(0o100600))).unwrap();
        assert!(matches!(creds, Credentials::SshKey { .. }));
    }

    #[test]
    fn gitea_ssh_key_pem_without_end_marker_is_rejected() {
        // A BEGIN without an END is a truncated file, not a key.
        let map = vars(&[(GITEA_SSH_KEY_VAR, SSH_KEY_PATH)]);
        let files = files(&[(SSH_KEY_PATH, "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n")]);
        let err =
            resolve_gitea_ssh_key(&lookup(&map), &opener(&files, Some(0o100600))).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
    }

    // --- Production secret-file reader tests (real temp files) ---

    use std::sync::atomic::{AtomicU64, Ordering};

    static SECRET_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// A temp file under the system temp dir, removed on drop.
    struct TempSecretFile(PathBuf);

    impl TempSecretFile {
        fn write(contents: &[u8]) -> Self {
            let n = SECRET_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = crate::env::temp_dir()
                .join(format!("geectl-secret-test-{}-{n}", std::process::id()));
            std::fs::write(&path, contents).expect("write temp secret file");
            TempSecretFile(path)
        }
    }

    impl Drop for TempSecretFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn production_secret_reader_accepts_a_small_file() {
        let file = TempSecretFile::write(b"tok3n\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file.0, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(read_secret_file_production(&file.0).unwrap(), "tok3n\n");
    }

    #[test]
    #[cfg(unix)]
    fn production_secret_reader_refuses_group_or_other_readable_file() {
        use std::os::unix::fs::PermissionsExt;
        for mode in [0o644, 0o640, 0o604, 0o666] {
            let file = TempSecretFile::write(b"tok3n\n");
            std::fs::set_permissions(&file.0, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = read_secret_file_production(&file.0).unwrap_err();
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::InvalidInput,
                "mode {mode:o}"
            );
            let text = err.to_string();
            assert!(
                text.contains("readable by group or other") && text.contains("chmod 600"),
                "mode {mode:o}"
            );
            assert!(!text.contains("tok3n"), "mode {mode:o}");
        }
        for mode in [0o600, 0o400] {
            let file = TempSecretFile::write(b"tok3n\n");
            std::fs::set_permissions(&file.0, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                read_secret_file_production(&file.0).unwrap(),
                "tok3n\n",
                "mode {mode:o}"
            );
        }
    }

    #[test]
    fn production_secret_reader_rejects_an_oversize_file() {
        let file = TempSecretFile::write(&vec![b'x'; MAX_SECRET_FILE_BYTES + 1]);
        let err = read_secret_file_production(&file.0).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    #[cfg(unix)]
    fn open_dir_nonblocking_opens_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert!(open_dir_nonblocking(dir.path()).is_ok());
    }

    #[test]
    #[cfg(unix)]
    fn open_dir_nonblocking_refuses_a_regular_file_at_open() {
        // The refusal comes from the open itself (ENOTDIR), not
        // from a later type check: opening the same path as a file
        // would succeed, so this pins the `O_DIRECTORY` open.
        let file = TempSecretFile::write(b"Name: foo\n");
        let err = open_dir_nonblocking(&file.0).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR));
    }

    #[test]
    #[cfg(unix)]
    fn open_dir_nonblocking_refuses_a_device_at_open() {
        // A device is refused by the open itself, before its open
        // handler can run: `/dev/null` opens fine as a file, so
        // only the directory open refuses it.
        let err = open_dir_nonblocking(std::path::Path::new("/dev/null")).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR));
    }

    #[test]
    fn production_reader_refuses_an_unboundable_cap() {
        // `max_bytes + 1` overflows for `usize::MAX`: in an
        // unchecked build it would wrap to zero and read nothing
        // successfully. The checked arithmetic refuses instead.
        let file = TempSecretFile::write(b"tok3n\n");
        let err = read_bounded_file_production(&file.0, usize::MAX).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    #[cfg(unix)]
    fn production_secret_reader_rejects_a_non_regular_file() {
        // /dev/null opens fine but is not a regular file.
        let err = read_secret_file_production(Path::new("/dev/null")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    #[cfg(unix)]
    fn production_secret_opener_returns_the_open_files_mode() {
        use std::os::unix::fs::PermissionsExt;
        let file = TempSecretFile::write(b"tok3n\n");
        std::fs::set_permissions(&file.0, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (mode, content) = open_secret_file_production(&file.0).unwrap();
        assert_eq!(content, "tok3n\n");
        assert_eq!(mode, Some(0o100600));
    }

    #[test]
    #[cfg(unix)]
    fn production_secret_opener_refuses_a_symlink() {
        // The no-follow open refuses the link itself, before any
        // target is opened — refused, not silently read.
        let file = TempSecretFile::write(b"tok3n\n");
        let link = crate::env::temp_dir().join(format!(
            "geectl-secret-link-{}-{}",
            std::process::id(),
            SECRET_FILE_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::os::unix::fs::symlink(&file.0, &link).unwrap();
        let err = open_secret_file_production(&link).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_file(&link);
    }

    #[test]
    #[cfg(windows)]
    fn production_secret_opener_refuses_a_symlink_on_windows() {
        // The no-follow open returns the link itself on Windows,
        // and the type check refuses it: the target is never read.
        let file = TempSecretFile::write(b"tok3n\n");
        // The link lives under a temporary-directory guard, so it
        // is removed with the directory however the test exits.
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("geectl-secret-link");
        if let Err(e) = std::os::windows::fs::symlink_file(&file.0, &link) {
            // Creating a symlink needs Developer Mode or the
            // SeCreateSymbolicLinkPrivilege privilege: hosts
            // without it cannot set the test up, so the test
            // skips instead of failing before the reader is
            // exercised. Windows reports a missing privilege
            // as ERROR_PRIVILEGE_NOT_HELD (raw 1314), which
            // std does not map to PermissionDenied, so the
            // raw code is checked too; any other setup
            // failure stays fatal.
            if e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(1314) {
                eprintln!("skipping symlink test: no symlink privilege: {e}");
                return;
            }
            panic!("symlink creation failed: {e}");
        }
        let err = open_secret_file_production(&link).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    #[cfg(unix)]
    fn production_secret_opener_refuses_a_directory() {
        let err = open_secret_file_production(&crate::env::temp_dir()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    #[cfg(unix)]
    fn production_secret_opener_does_not_block_on_a_fifo() {
        // A FIFO with no writer blocks a plain open forever; the
        // non-blocking open returns at once, and the regular-file
        // check refuses it. If the open ever blocked, this test
        // would hang rather than fail — that is the signal.
        let path = crate::env::temp_dir().join(format!(
            "geectl-secret-fifo-{}-{}",
            std::process::id(),
            SECRET_FILE_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let status = crate::env::command("mkfifo")
            .arg(&path)
            .status()
            .expect("mkfifo must be available to create the test FIFO");
        assert!(status.success(), "mkfifo must create the test FIFO");

        let err = open_secret_file_production(&path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let _ = std::fs::remove_file(&path);
    }

    const TEST_PRIVATE_KEY: &str =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nZmFrZQ==\n-----END OPENSSH PRIVATE KEY-----\n";
    const TEST_PUBLIC_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@example\n";
    const TEST_FINGERPRINT: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";

    #[test]
    fn obs_signature_resolves_from_a_private_key_file() {
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, "/run/secrets/obs-key"),
        ]);
        let files = files(&[("/run/secrets/obs-key", TEST_PRIVATE_KEY)]);
        let creds = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&files, Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(
            creds,
            Credentials::Signature { ref username, key: SignatureKey::File(ref path) }
            if username == "alice" && path == Path::new("/run/secrets/obs-key")
        ));
        assert_eq!(creds.username(), Some("alice"));
    }

    #[test]
    fn obs_signature_resolves_from_a_public_key_file_and_a_fingerprint() {
        // A public key file names the agent-held private half;
        // it is not a secret, so a world-readable mode is fine.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, "/home/alice/.ssh/id_ed25519.pub"),
        ]);
        let files = files(&[("/home/alice/.ssh/id_ed25519.pub", TEST_PUBLIC_KEY)]);
        let creds = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&files, Some(0o100644)),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Signature { .. }));
        // A fingerprint names an agent key directly and reads
        // no file.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
        ]);
        let creds = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(
            creds,
            Credentials::Signature { key: SignatureKey::Fingerprint(ref fp), .. }
            if fp == TEST_FINGERPRINT
        ));
    }

    #[test]
    fn obs_signature_half_configured_is_config_error() {
        // Key without username.
        let map = vars(&[(OBS_SSH_KEY_VAR, TEST_FINGERPRINT)]);
        let err = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(OBS_USERNAME_VAR));
        // Username alone names every way to complete it.
        let map = vars(&[(OBS_USERNAME_VAR, "alice")]);
        let err = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(OBS_SSH_KEY_VAR));
        // An empty key value is a misconfiguration, not a path.
        let map = vars(&[(OBS_USERNAME_VAR, "alice"), (OBS_SSH_KEY_VAR, "  ")]);
        let err = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(OBS_SSH_KEY_VAR));
    }

    #[test]
    fn obs_signature_key_file_is_validated() {
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, "/run/secrets/obs-key"),
        ]);
        // A group/other-readable private key is refused.
        let files = files(&[("/run/secrets/obs-key", TEST_PRIVATE_KEY)]);
        let err = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&files, Some(0o100644)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("chmod 600"));
        // Content that is neither a private key nor a public
        // key line is refused, naming the variable.
        let files = self::files(&[("/run/secrets/obs-key", "not a key\n")]);
        let err = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&files, Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(OBS_SSH_KEY_VAR));
        // A missing file is refused.
        let err = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        // A malformed fingerprint names the expected form
        // instead of failing as a missing file.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, "SHA256:short"),
        ]);
        let err = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("not a valid SHA256: fingerprint"));
        // Surrounding whitespace on a key path is trimmed, like
        // the fingerprint form.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, "  /run/secrets/obs-key  "),
        ]);
        let files = self::files(&[("/run/secrets/obs-key", TEST_PRIVATE_KEY)]);
        let creds = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&files, Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Signature { .. }));
    }

    #[test]
    fn obs_signature_username_is_validated() {
        // A colon is rejected too: no OBS login carries one,
        // and `home:al:ice` is a subproject of `home:al`, not
        // a distinct user home.
        for bad in ["al\"ice", "al\\ice", "al\u{1}ice", "   ", "alïce", "al:ice"] {
            let map = vars(&[(OBS_USERNAME_VAR, bad), (OBS_SSH_KEY_VAR, TEST_FINGERPRINT)]);
            let err = resolve_obs_plain(
                &lookup(&map),
                &reader(&empty_files()),
                &opener(&empty_files(), Some(0o100600)),
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{bad:?}");
            assert!(err.context.contains(OBS_USERNAME_VAR));
        }
    }

    #[test]
    fn obs_precedence_is_signature_then_token_then_basic() {
        // SSH Signature is the mandated form: a password source
        // beside an SSH key in one scope is refused, never
        // silently preferred or fallen back to. The refusal names
        // the variables to unset and never the password value.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_PASSWORD_VAR, "s3cr3t"),
            (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
        ]);
        let err = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(OBS_SSH_KEY_VAR), "{}", err.context);
        assert!(err.context.contains(OBS_PASSWORD_VAR), "{}", err.context);
        assert!(
            err.context.contains(OBS_PASSWORD_FILE_VAR),
            "{}",
            err.context
        );
        assert!(err.context.contains("unset"), "{}", err.context);
        assert!(!err.context.contains("s3cr3t"), "{}", err.context);
        // The password-file form beside an SSH key refuses the
        // same way, before the file is read.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_PASSWORD_FILE_VAR, "/run/secrets/obs-password"),
            (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
        ]);
        let err = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains(OBS_PASSWORD_FILE_VAR),
            "{}",
            err.context
        );
        // An SSH key wins over an API token: a malformed token
        // under a valid SSH key is ignored, not validated.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
            (OBS_APIKEY_VAR, "   \n"),
        ]);
        let creds = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Signature { .. }));
        // A half-configured SSH key is not short-circuited by a
        // token: SSH is resolved first and fails closed.
        let map = vars(&[
            (OBS_APIKEY_VAR, "token-value"),
            (OBS_SSH_KEY_VAR, "/nonexistent/key"),
        ]);
        let err = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        // Without an SSH key, a token still wins over a Basic
        // pair, and Basic alone still resolves as the fallback.
        let map = vars(&[
            (OBS_APIKEY_VAR, "token-value"),
            (OBS_USERNAME_VAR, "alice"),
            (OBS_PASSWORD_VAR, "s3cr3t"),
        ]);
        let creds = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Bearer { .. }));
        let map = vars(&[(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "s3cr3t")]);
        let creds = resolve_obs_plain(
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Basic { .. }));
    }

    #[test]
    fn obs_ssh_and_password_refused_in_alias_and_basic_only_scopes() {
        // The refusal is scope-complete: one alias's SSH key
        // beside that alias's password refuses naming the alias
        // variables, and the Basic-only resolvers refuse the same
        // both-set scope instead of handing back Basic.
        let instances = instances(&[("example", "https://api.example.org")]);
        let map = vars(&[
            ("GEECTL_OBS_USERNAME_EXAMPLE", "alice"),
            ("GEECTL_OBS_PASSWORD_EXAMPLE", "s3cr3t"),
            ("GEECTL_OBS_SSH_KEY_EXAMPLE", TEST_FINGERPRINT),
        ]);
        let err = resolve_obs_for_instance(
            "example",
            "https://api.opensuse.org",
            &instances,
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("GEECTL_OBS_SSH_KEY_EXAMPLE"),
            "{}",
            err.context
        );
        assert!(
            err.context.contains("GEECTL_OBS_PASSWORD_EXAMPLE"),
            "{}",
            err.context
        );
        assert!(!err.context.contains("s3cr3t"), "{}", err.context);
        let err = resolve_obs_basic_for_url(
            "https://api.example.org",
            "https://api.opensuse.org",
            &instances,
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("GEECTL_OBS_SSH_KEY_EXAMPLE"),
            "{}",
            err.context
        );
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_PASSWORD_VAR, "s3cr3t"),
            (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
        ]);
        let err = resolve_obs_basic(&lookup(&map), &reader(&empty_files())).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(OBS_SSH_KEY_VAR), "{}", err.context);
        assert!(!err.context.contains("s3cr3t"), "{}", err.context);
    }

    #[test]
    fn obs_basic_only_alias_ssh_key_never_falls_back_to_plain_basic() {
        // An alias with only its SSH key set is a configured
        // alias scope: the Basic-only resolver must not fall
        // through to the plain Basic pair for the same URL, or
        // the password crosses the wire despite the SSH key
        // configured for that instance.
        let instances = instances(&[("example", "https://api.opensuse.org")]);
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_PASSWORD_VAR, "s3cr3t"),
            ("GEECTL_OBS_SSH_KEY_EXAMPLE", TEST_FINGERPRINT),
        ]);
        let err = resolve_obs_basic_for_url(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &instances,
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        // The alias is also the default, so this is the
        // cross-scope same-instance refusal, in both forms.
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        let err = resolve_obs_basic_for_url_optional(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &instances,
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
    }

    #[test]
    fn obs_basic_only_ssh_key_without_password_names_unset_first() {
        // Basic-only resolution with an SSH key set and no
        // password source: the diagnostic must not suggest
        // adding a password beside the key (that is refused);
        // it tells the caller to unset the key first. Both
        // strict and optional forms, alias and plain scopes,
        // with and without a username, and no plain password
        // anywhere (a plain password would exit through the
        // cross-scope guard instead).
        let instances = instances(&[("example", "https://api.example.org")]);
        for map in [
            vars(&[
                ("GEECTL_OBS_USERNAME_EXAMPLE", "alice"),
                ("GEECTL_OBS_SSH_KEY_EXAMPLE", TEST_FINGERPRINT),
            ]),
            vars(&[("GEECTL_OBS_SSH_KEY_EXAMPLE", TEST_FINGERPRINT)]),
        ] {
            let err = resolve_obs_basic_for_url(
                "https://api.example.org",
                "https://api.opensuse.org",
                &instances,
                &lookup(&map),
                &reader(&empty_files()),
                &opener(&empty_files(), Some(0o100600)),
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{}", err.context);
            assert!(
                err.context
                    .contains("unset GEECTL_OBS_SSH_KEY_EXAMPLE before configuring a password"),
                "{}",
                err.context
            );
            let err = resolve_obs_basic_for_url_optional(
                "https://api.example.org",
                "https://api.opensuse.org",
                &instances,
                &lookup(&map),
                &reader(&empty_files()),
                &opener(&empty_files(), Some(0o100600)),
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{}", err.context);
            assert!(
                err.context
                    .contains("unset GEECTL_OBS_SSH_KEY_EXAMPLE before configuring a password"),
                "{}",
                err.context
            );
        }
        for map in [
            vars(&[
                (OBS_USERNAME_VAR, "alice"),
                (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
            ]),
            vars(&[(OBS_SSH_KEY_VAR, TEST_FINGERPRINT)]),
        ] {
            let err = resolve_obs_basic(&lookup(&map), &reader(&empty_files())).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{}", err.context);
            assert!(
                err.context
                    .contains("unset GEECTL_OBS_SSH_KEY before configuring a password"),
                "{}",
                err.context
            );
        }
    }

    #[test]
    fn obs_cross_scope_ssh_and_password_refused_when_alias_is_default() {
        // The alias URL is also the default URL, so the alias
        // and plain scopes name the same instance: an SSH key
        // in one scope beside a password source in the other
        // is refused in both directions and both resolvers,
        // never silently preferred or ignored.
        let instances = instances(&[("example", "https://api.opensuse.org")]);
        for map in [
            vars(&[
                ("GEECTL_OBS_USERNAME_EXAMPLE", "alice"),
                ("GEECTL_OBS_PASSWORD_EXAMPLE", "s3cr3t"),
                (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
            ]),
            vars(&[
                ("GEECTL_OBS_USERNAME_EXAMPLE", "alice"),
                ("GEECTL_OBS_SSH_KEY_EXAMPLE", TEST_FINGERPRINT),
                (OBS_PASSWORD_VAR, "s3cr3t"),
            ]),
        ] {
            let err = resolve_obs_for_url(
                "https://api.opensuse.org",
                "https://api.opensuse.org",
                &instances,
                &lookup(&map),
                &reader(&empty_files()),
                &opener(&empty_files(), Some(0o100600)),
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{}", err.context);
            assert!(!err.context.contains("s3cr3t"), "{}", err.context);
            let err = resolve_obs_basic_for_url(
                "https://api.opensuse.org",
                "https://api.opensuse.org",
                &instances,
                &lookup(&map),
                &reader(&empty_files()),
                &opener(&empty_files(), Some(0o100600)),
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{}", err.context);
            assert!(!err.context.contains("s3cr3t"), "{}", err.context);
        }
    }

    #[test]
    fn instance_flag_cross_scope_ssh_and_password_refused_when_alias_is_default() {
        // `--instance` is not an exception to the same-instance
        // rule: when the alias URL is also the configured
        // default, an SSH key in one scope beside a password
        // source in the other is refused in both directions
        // and both forms, never silently preferred or ignored.
        let table = instances(&[("example", "https://api.opensuse.org")]);
        for map in [
            vars(&[
                ("GEECTL_OBS_USERNAME_EXAMPLE", "alice"),
                ("GEECTL_OBS_PASSWORD_EXAMPLE", "s3cr3t"),
                (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
            ]),
            vars(&[
                ("GEECTL_OBS_USERNAME_EXAMPLE", "alice"),
                ("GEECTL_OBS_SSH_KEY_EXAMPLE", TEST_FINGERPRINT),
                (OBS_PASSWORD_VAR, "s3cr3t"),
            ]),
            vars(&[
                ("GEECTL_OBS_USERNAME_EXAMPLE", "alice"),
                ("GEECTL_OBS_PASSWORD_FILE_EXAMPLE", "/run/secrets/pw"),
                (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
            ]),
        ] {
            let err = resolve_obs_for_instance(
                "example",
                "https://api.opensuse.org",
                &table,
                &lookup(&map),
                &reader(&empty_files()),
                &opener(&empty_files(), Some(0o100600)),
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{}", err.context);
            assert!(!err.context.contains("s3cr3t"), "{}", err.context);
            let err = resolve_obs_for_instance_optional(
                "example",
                "https://api.opensuse.org",
                &table,
                &lookup(&map),
                &reader(&empty_files()),
                &opener(&empty_files(), Some(0o100600)),
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{}", err.context);
        }
        // A different default: the plain scope names another
        // instance, so the alias Basic pair resolves and the
        // plain SSH key is neither borrowed nor a conflict.
        let map = vars(&[
            ("GEECTL_OBS_USERNAME_EXAMPLE", "alice"),
            ("GEECTL_OBS_PASSWORD_EXAMPLE", "s3cr3t"),
            (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
        ]);
        let creds = resolve_obs_for_instance(
            "example",
            "https://obs.example.org",
            &table,
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Basic { .. }));
    }

    #[test]
    fn plain_ssh_and_password_refused_under_alias_bearer_and_empty_alias() {
        // Alias URL = default: the plain scope names the same
        // instance, so its SSH-key-plus-password pair is
        // refused even when the alias Bearer would win, and
        // an empty alias does not read as not configured.
        let table = instances(&[("example", "https://api.opensuse.org")]);
        let map = vars(&[
            ("GEECTL_OBS_APIKEY_EXAMPLE", "alias-token"),
            (OBS_USERNAME_VAR, "alice"),
            (OBS_PASSWORD_VAR, "s3cr3t"),
            (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
        ]);
        let err = resolve_obs_for_url(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &table,
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError, "{}", err.context);
        assert!(err.context.contains(OBS_SSH_KEY_VAR), "{}", err.context);
        let err = resolve_obs_for_instance(
            "example",
            "https://api.opensuse.org",
            &table,
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError, "{}", err.context);
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_PASSWORD_VAR, "s3cr3t"),
            (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
        ]);
        let err = resolve_obs_for_instance_optional(
            "example",
            "https://api.opensuse.org",
            &table,
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError, "{}", err.context);
        assert!(!err.context.contains("s3cr3t"), "{}", err.context);
    }

    #[test]
    fn obs_basic_fallback_warning_names_the_resolved_scope() {
        // The plain scope keeps the plain names; an alias
        // scope names the alias variables it actually reads,
        // never the unsuffixed ones.
        assert_eq!(obs_basic_fallback_warning(None), OBS_BASIC_FALLBACK_WARNING);
        let warning = obs_basic_fallback_warning(Some("example"));
        assert!(
            warning.contains("GEECTL_OBS_USERNAME_EXAMPLE + GEECTL_OBS_SSH_KEY_EXAMPLE"),
            "{warning}"
        );
        assert!(warning.contains("GEECTL_OBS_PASSWORD_EXAMPLE"), "{warning}");
        assert!(!warning.contains("GEECTL_OBS_SSH_KEY;"), "{warning}");
        assert!(!warning.contains("(GEECTL_OBS_USERNAME +"), "{warning}");
    }

    #[test]
    fn obs_bearer_username_guidance_orders_the_unset_by_precedence() {
        // SSH outranks the API key (no unset first); Bearer
        // outranks Basic (unset first). The guidance must not
        // tell a caller to unset the key before SSH.
        assert!(OBS_BEARER_USERNAME_GUIDANCE.contains("SSH outranks the API key"));
        assert!(
            OBS_BEARER_USERNAME_GUIDANCE.contains("unset the OBS API key first (GEECTL_OBS_APIKEY")
        );
        assert!(!OBS_BEARER_USERNAME_GUIDANCE.contains("unset the OBS API key first, then"));
        // Alias-scope Bearer users get the suffixed forms, not
        // only plain names their alias never reads.
        assert!(OBS_BEARER_USERNAME_GUIDANCE.contains("_<ALIAS>"));
    }

    #[test]
    fn obs_signature_alias_scope_and_no_forwarding() {
        let instances = instances(&[("myinstance", "https://obs.example.org")]);
        let map = vars(&[
            ("GEECTL_OBS_USERNAME_MYINSTANCE", "alice"),
            ("GEECTL_OBS_SSH_KEY_MYINSTANCE", TEST_FINGERPRINT),
        ]);
        let creds = resolve_obs_for_url(
            "https://obs.example.org",
            "https://api.opensuse.org",
            &instances,
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Signature { .. }));
        assert!(obs_instance_vars_set("myinstance", &lookup(&map)));
        // The plain SSH key never forwards to another instance.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
        ]);
        let err = resolve_obs_for_url(
            "https://obs.example.org",
            "https://api.opensuse.org",
            &instances,
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialsNotForwarded);
        assert!(err.context.contains("GEECTL_OBS_SSH_KEY_MYINSTANCE"));
    }

    #[test]
    fn obs_has_any_credential_sees_plain_and_other_alias_variables() {
        // The absent-vs-misconfigured split: nothing set anywhere
        // reads as absent; a plain variable or another alias's
        // variable reads as configured, so the flagged alias's
        // absence fails closed instead of planning anonymously.
        let _plain_user = RestoreVar::remove("GEECTL_OBS_USERNAME");
        let _plain_pass = RestoreVar::remove("GEECTL_OBS_PASSWORD");
        let _plain_pass_file = RestoreVar::remove("GEECTL_OBS_PASSWORD_FILE");
        let _plain_key = RestoreVar::remove("GEECTL_OBS_APIKEY");
        let _plain_key_file = RestoreVar::remove("GEECTL_OBS_APIKEY_FILE");
        let _plain_ssh_key = RestoreVar::remove("GEECTL_OBS_SSH_KEY");
        let _example_user = RestoreVar::remove("GEECTL_OBS_USERNAME_EXAMPLE");
        let _example_pass = RestoreVar::remove("GEECTL_OBS_PASSWORD_EXAMPLE");
        let _example_pass_file = RestoreVar::remove("GEECTL_OBS_PASSWORD_FILE_EXAMPLE");
        let _example_key = RestoreVar::remove("GEECTL_OBS_APIKEY_EXAMPLE");
        let _example_key_file = RestoreVar::remove("GEECTL_OBS_APIKEY_FILE_EXAMPLE");
        let _example_ssh_key = RestoreVar::remove("GEECTL_OBS_SSH_KEY_EXAMPLE");
        let _other_user = RestoreVar::remove("GEECTL_OBS_USERNAME_OTHER");
        let _other_pass = RestoreVar::remove("GEECTL_OBS_PASSWORD_OTHER");
        let _other_pass_file = RestoreVar::remove("GEECTL_OBS_PASSWORD_FILE_OTHER");
        let _other_key = RestoreVar::remove("GEECTL_OBS_APIKEY_OTHER");
        let _other_key_file = RestoreVar::remove("GEECTL_OBS_APIKEY_FILE_OTHER");
        let _other_ssh_key = RestoreVar::remove("GEECTL_OBS_SSH_KEY_OTHER");
        let instances = vec![
            ("example".to_string(), "https://api.example.org".to_string()),
            ("other".to_string(), "https://other.example.org".to_string()),
        ];
        assert!(!EnvObsAuth::obs_has_any_credential(&instances).unwrap());
        let _plain_user = RestoreVar::set("GEECTL_OBS_USERNAME", "alice");
        assert!(EnvObsAuth::obs_has_any_credential(&instances).unwrap());
        let _plain_user = RestoreVar::remove("GEECTL_OBS_USERNAME");
        let _other_user = RestoreVar::set("GEECTL_OBS_USERNAME_OTHER", "carol");
        assert!(EnvObsAuth::obs_has_any_credential(&instances).unwrap());
    }

    #[test]
    #[cfg(unix)]
    fn obs_instance_has_any_credential_fails_on_a_non_utf8_alias_variable() {
        // The presence check sees what the resolver sees: a
        // non-UTF-8 alias variable fails here instead of reading
        // as present (raw var_os) or absent.
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let var = "GEECTL_OBS_USERNAME_EXAMPLE";
        let _guard = RestoreVar::set_os(var, OsStr::from_bytes(b"\xff").to_os_string());
        let err = EnvObsAuth::obs_instance_has_any_credential("example").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
    }

    #[test]
    fn gitea_has_any_token_sees_plain_and_other_alias_tokens() {
        // Same split as the OBS side: nothing set anywhere reads
        // as absent; a plain token or another alias's token reads
        // as configured.
        let _plain = RestoreVar::remove("GEECTL_GITEA_TOKEN");
        let _plain_file = RestoreVar::remove("GEECTL_GITEA_TOKEN_FILE");
        let _example = RestoreVar::remove("GEECTL_GITEA_TOKEN_EXAMPLE");
        let _example_file = RestoreVar::remove("GEECTL_GITEA_TOKEN_FILE_EXAMPLE");
        let _other = RestoreVar::remove("GEECTL_GITEA_TOKEN_OTHER");
        let _other_file = RestoreVar::remove("GEECTL_GITEA_TOKEN_FILE_OTHER");
        let instances = vec![
            (
                "example".to_string(),
                "https://gitea.example.org".to_string(),
            ),
            ("other".to_string(), "https://other.example.org".to_string()),
        ];
        assert!(!EnvGiteaAuth::gitea_has_any_token(&instances).unwrap());
        let _plain = RestoreVar::set("GEECTL_GITEA_TOKEN", "tok");
        assert!(EnvGiteaAuth::gitea_has_any_token(&instances).unwrap());
        let _plain = RestoreVar::remove("GEECTL_GITEA_TOKEN");
        let _other = RestoreVar::set("GEECTL_GITEA_TOKEN_OTHER", "tok");
        assert!(EnvGiteaAuth::gitea_has_any_token(&instances).unwrap());
    }

    #[test]
    fn obs_alias_vars_uppercase_the_alias_as_written() {
        assert_eq!(
            obs_alias_vars("MyInstance"),
            (
                "GEECTL_OBS_USERNAME_MYINSTANCE".to_string(),
                "GEECTL_OBS_PASSWORD_MYINSTANCE".to_string(),
                "GEECTL_OBS_PASSWORD_FILE_MYINSTANCE".to_string(),
                "GEECTL_OBS_APIKEY_MYINSTANCE".to_string(),
                "GEECTL_OBS_APIKEY_FILE_MYINSTANCE".to_string(),
                "GEECTL_OBS_SSH_KEY_MYINSTANCE".to_string(),
            )
        );
    }

    #[test]
    fn alias_vars_win_over_plain_vars_for_their_url() {
        let map = vars(&[
            (OBS_USERNAME_VAR, "plain-user"),
            (OBS_PASSWORD_VAR, "plain-secret"),
            ("GEECTL_OBS_USERNAME_EXAMPLE", "target-user"),
            ("GEECTL_OBS_PASSWORD_EXAMPLE", "target-secret"),
        ]);
        let creds = resolve_obs_basic_for_url(
            "https://api.example.org",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(
            matches!(creds, Credentials::Basic { ref username, ref password }
            if username == "target-user" && password == "target-secret")
        );
    }

    #[test]
    fn default_url_falls_back_to_plain_vars() {
        let map = vars(&[
            (OBS_USERNAME_VAR, "plain-user"),
            (OBS_PASSWORD_VAR, "plain-secret"),
        ]);
        let creds = resolve_obs_basic_for_url(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(
            matches!(creds, Credentials::Basic { ref username, ref password }
            if username == "plain-user" && password == "plain-secret")
        );
        // The same instance spelled with its default port still
        // takes the plain variables.
        let creds = resolve_obs_basic_for_url(
            "https://api.opensuse.org:443",
            "https://api.opensuse.org",
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Basic { .. }));
    }

    #[test]
    fn alias_defined_but_unset_with_plain_vars_configured_names_the_alias_vars() {
        let map = vars(&[
            (OBS_USERNAME_VAR, "plain-user"),
            (OBS_PASSWORD_VAR, "plain-secret"),
        ]);
        let err = resolve_obs_basic_for_url(
            "https://api.example.org",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialsNotForwarded);
        assert!(
            err.context.contains("GEECTL_OBS_USERNAME_EXAMPLE"),
            "alias username var name missing from the error"
        );
        assert!(
            err.context.contains("GEECTL_OBS_PASSWORD_EXAMPLE"),
            "alias password var name missing from the error"
        );
        // The default's credentials never leak into the message.
        assert!(!err.context.contains("plain-user"));
        assert!(!err.context.contains("plain-secret"));
    }

    #[test]
    fn other_url_with_no_alias_names_the_instances_entry() {
        let map = vars(&[
            (OBS_USERNAME_VAR, "plain-user"),
            (OBS_PASSWORD_VAR, "plain-secret"),
        ]);
        let err = resolve_obs_basic_for_url(
            "https://api.example.org",
            "https://api.opensuse.org",
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialsNotForwarded);
        assert!(
            err.context.contains("[instances]"),
            "instances entry missing from the error"
        );
        assert!(
            err.context.contains("https://api.example.org"),
            "URL missing from the error"
        );
        assert!(!err.context.contains("plain-user"));
        assert!(!err.context.contains("plain-secret"));
    }

    #[test]
    fn no_alias_guidance_quotes_the_url_for_toml() {
        // A quote in the URL must not break the TOML example in
        // the error: the TOML serializer renders it as a literal
        // string, so the quote needs no escape and the line stays
        // one valid TOML assignment.
        let map = vars(&[
            (OBS_USERNAME_VAR, "plain-user"),
            (OBS_PASSWORD_VAR, "plain-secret"),
        ]);
        let err = resolve_obs_basic_for_url(
            "http://127.0.0.1\"x:3000",
            "https://api.opensuse.org",
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialsNotForwarded);
        // The TOML serializer renders a string containing a
        // quote as a literal string ('...'), not a basic string
        // with an escape — still valid TOML (see
        // no_alias_guidance_example_is_valid_toml).
        assert!(
            err.context
                .contains("myinstance = 'http://127.0.0.1\"x:3000'")
        );
    }

    #[test]
    fn no_alias_guidance_example_is_valid_toml() {
        // The example must parse as TOML and round-trip the URL —
        // including a control character, which `Debug` would render
        // as `\u{...}` (not valid TOML), and a quote, which the
        // serializer renders as a literal string.
        for url in ["http://127.0.0.1\u{1}x:3000", "http://127.0.0.1\"x:3000"] {
            let map = vars(&[
                (OBS_USERNAME_VAR, "plain-user"),
                (OBS_PASSWORD_VAR, "plain-secret"),
            ]);
            let err = resolve_obs_basic_for_url(
                url,
                "https://api.opensuse.org",
                &instances(&[]),
                &lookup(&map),
                &reader(&empty_files()),
                &opener(&empty_files(), Some(0o100600)),
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::CredentialsNotForwarded);
            let example = err
                .context
                .split("myinstance = ")
                .nth(1)
                .expect("guidance example missing")
                .split(") and set")
                .next()
                .expect("guidance example unterminated");
            let doc = format!("[instances]\nmyinstance = {example}\n");
            let value: toml::Value = toml::from_str(&doc).expect("example must parse as TOML");
            assert_eq!(value["instances"]["myinstance"].as_str(), Some(url));
        }
    }

    #[test]
    fn other_url_with_nothing_configured_refuses_and_optional_is_none() {
        let map = vars(&[]);
        let err = resolve_obs_basic_for_url(
            "https://api.example.org",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(err.context.contains("GEECTL_OBS_USERNAME_EXAMPLE"));
        let creds = resolve_obs_basic_for_url_optional(
            "https://api.example.org",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(creds.is_none());
    }

    #[test]
    fn obs_for_url_with_nothing_configured_refuses_missing_credentials() {
        // Everything authenticated: a credential-less read refuses
        // at resolution, like a mutation — the resolver never hands
        // back a credential-less credential a caller could read with.
        let map = vars(&[]);
        for (url, default_url, table) in [
            (
                "https://api.opensuse.org",
                "https://api.opensuse.org",
                instances(&[]),
            ),
            (
                "https://api.example.org",
                "https://api.opensuse.org",
                instances(&[("example", "https://api.example.org")]),
            ),
            (
                "https://api.example.org",
                "https://api.opensuse.org",
                instances(&[]),
            ),
        ] {
            let err = resolve_obs_for_url(
                url,
                default_url,
                &table,
                &lookup(&map),
                &reader(&empty_files()),
                &opener(&empty_files(), Some(0o100600)),
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MissingCredentials, "url {url}");
        }
        let err = resolve_for_call(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            None,
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
    }

    #[test]
    fn missing_credentials_error_never_echoes_url_userinfo() {
        // The URL is caller-supplied at the pub entry points: a
        // userinfo or credential-query URL must not leak into
        // the error context.
        let err = missing_obs_credentials(
            "https://alice:s3cr3t-marker@api.example.org?token=tok3n-marker",
            "https://api.opensuse.org",
            &instances(&[]),
            false,
        );
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(!err.context.contains("s3cr3t-marker"), "{}", err.context);
        assert!(!err.context.contains("tok3n-marker"), "{}", err.context);
    }

    #[test]
    fn gitea_for_url_with_nothing_configured_refuses_missing_credentials() {
        let map = vars(&[]);
        for (url, default_url, table) in [
            (
                "https://src.opensuse.org",
                "https://src.opensuse.org",
                instances(&[]),
            ),
            (
                "https://gitea.example.org",
                "https://src.opensuse.org",
                instances(&[("example", "https://gitea.example.org")]),
            ),
            (
                "https://gitea.example.org",
                "https://src.opensuse.org",
                instances(&[]),
            ),
        ] {
            let err = resolve_gitea_bearer_for_url(
                url,
                default_url,
                &table,
                &lookup(&map),
                &reader(&empty_files()),
            )
            .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::MissingCredentials, "url {url}");
        }
    }

    #[test]
    fn alias_half_configured_is_config_error_naming_the_alias_var() {
        let map = vars(&[("GEECTL_OBS_USERNAME_EXAMPLE", "target-user")]);
        let err = resolve_obs_basic_for_url(
            "https://api.example.org",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("GEECTL_OBS_USERNAME_EXAMPLE"),
            "alias username var name missing from the error"
        );
    }

    #[test]
    fn different_url_half_configured_plain_pair_names_the_alias_vars() {
        let map = vars(&[(OBS_USERNAME_VAR, "plain-user")]);
        let err = resolve_obs_basic_for_url(
            "https://api.example.org",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.context.contains("GEECTL_OBS_USERNAME_EXAMPLE"),
            "alias username var name missing from the error"
        );
        assert!(
            err.context.contains("GEECTL_OBS_PASSWORD_EXAMPLE"),
            "alias password var name missing from the error"
        );
    }

    #[test]
    fn alias_password_file_is_read() {
        let map = vars(&[
            ("GEECTL_OBS_USERNAME_TARGET", "admin"),
            (
                "GEECTL_OBS_PASSWORD_FILE_TARGET",
                "/run/secrets/target-password",
            ),
        ]);
        let files = files(&[("/run/secrets/target-password", "target-secret\n")]);
        let creds = resolve_obs_basic_for_url(
            "http://127.0.0.1:3001",
            "http://127.0.0.1:3000",
            &instances(&[("target", "http://127.0.0.1:3001")]),
            &lookup(&map),
            &reader(&files),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(
            matches!(creds, Credentials::Basic { ref username, ref password }
            if username == "admin" && password == "target-secret")
        );
    }

    #[test]
    fn ports_distinguish_instances_on_one_host() {
        // The two live stacks share 127.0.0.1 and differ only by
        // port: the alias variables for one must not apply to the
        // other.
        let table = instances(&[
            ("live1", "http://127.0.0.1:3000"),
            ("live2", "http://127.0.0.1:3001"),
        ]);
        let map = vars(&[
            ("GEECTL_OBS_USERNAME_LIVE2", "target-user"),
            ("GEECTL_OBS_PASSWORD_LIVE2", "target-secret"),
        ]);
        // Port 3000 sees none of the 3001 variables: the strict
        // resolution refuses, the optional form reads absent.
        let err = resolve_obs_basic_for_url(
            "http://127.0.0.1:3000",
            "http://127.0.0.1:3000",
            &table,
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        let creds = resolve_obs_basic_for_url_optional(
            "http://127.0.0.1:3000",
            "http://127.0.0.1:3000",
            &table,
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(creds.is_none());
        // Port 3001 sees its own.
        let creds = resolve_obs_basic_for_url(
            "http://127.0.0.1:3001",
            "http://127.0.0.1:3000",
            &table,
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(
            matches!(creds, Credentials::Basic { ref username, ref password }
            if username == "target-user" && password == "target-secret")
        );
    }

    #[test]
    fn obs_token_alias_vars_win_over_plain_vars_for_their_url() {
        let map = vars(&[
            (OBS_USERNAME_VAR, "plain-user"),
            (OBS_PASSWORD_VAR, "plain-secret"),
            ("GEECTL_OBS_APIKEY_EXAMPLE", "alias-token"),
        ]);
        let creds = resolve_obs_for_url(
            "https://api.example.org",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Bearer { ref token } if token == "alias-token"));
    }

    #[test]
    fn obs_token_plain_token_for_default_url() {
        let map = vars(&[(OBS_APIKEY_VAR, "plain-token")]);
        let creds = resolve_obs_for_url(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Bearer { ref token } if token == "plain-token"));
    }

    #[test]
    fn obs_token_takes_precedence_over_basic_for_one_alias() {
        // The token contract: a token and a Basic pair set for one
        // alias resolve to the token — the password is never fallen
        // back to, so its presence changes nothing.
        let map = vars(&[
            ("GEECTL_OBS_APIKEY_EXAMPLE", "alias-token"),
            ("GEECTL_OBS_USERNAME_EXAMPLE", "alias-user"),
            ("GEECTL_OBS_PASSWORD_EXAMPLE", "alias-secret"),
        ]);
        let creds = resolve_obs_for_url(
            "https://api.example.org",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Bearer { ref token } if token == "alias-token"));
    }

    #[test]
    fn obs_token_takes_precedence_over_a_half_configured_basic_pair() {
        // Precedence resolves before validation of the losing kind:
        // a username with no password is ignored when a token is
        // set, not a half-configured pair error.
        let map = vars(&[
            (OBS_APIKEY_VAR, "plain-token"),
            (OBS_USERNAME_VAR, "plain-user"),
        ]);
        let creds = resolve_obs_for_url(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Bearer { ref token } if token == "plain-token"));
    }

    #[test]
    fn obs_token_takes_precedence_over_a_password_only_basic_pair() {
        // The mirror of the username-only half: a password with no
        // username is ignored when a token is set, not a
        // half-configured pair error.
        let map = vars(&[
            (OBS_APIKEY_VAR, "plain-token"),
            (OBS_PASSWORD_VAR, "plain-secret"),
        ]);
        let creds = resolve_obs_for_url(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Bearer { ref token } if token == "plain-token"));
    }

    #[test]
    fn obs_malformed_token_with_valid_basic_fails_closed() {
        // The sharp edge of "never falls back to the password": a
        // token that fails validation is a ConfigError even when a
        // valid Basic pair is set — the password is not silently
        // used instead.
        let map = vars(&[
            (OBS_APIKEY_VAR, "   \n"),
            (OBS_USERNAME_VAR, "plain-user"),
            (OBS_PASSWORD_VAR, "plain-secret"),
        ]);
        let err = resolve_obs_for_url(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(OBS_APIKEY_VAR));
        assert!(!err.context.contains("plain-secret"));
    }

    #[test]
    fn obs_unreadable_token_file_with_valid_basic_fails_closed() {
        // Same rule, file-backed: a token file that cannot be read
        // fails closed naming the path, even with a valid Basic
        // pair set.
        let map = vars(&[
            (OBS_APIKEY_FILE_VAR, "/run/secrets/obs-token"),
            (OBS_USERNAME_VAR, "plain-user"),
            (OBS_PASSWORD_VAR, "plain-secret"),
        ]);
        let err = resolve_obs_for_url(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("/run/secrets/obs-token"));
        assert!(!err.context.contains("plain-secret"));
    }

    #[test]
    fn obs_both_token_sources_with_valid_basic_fails_closed_for_one_alias() {
        // Within-kind ambiguity stays an error at scope level too:
        // both token sources set for one alias fail closed naming
        // the token variables, even with a valid Basic pair set.
        let map = vars(&[
            ("GEECTL_OBS_APIKEY_EXAMPLE", "alias-token"),
            ("GEECTL_OBS_APIKEY_FILE_EXAMPLE", "/run/secrets/alias-token"),
            ("GEECTL_OBS_USERNAME_EXAMPLE", "alias-user"),
            ("GEECTL_OBS_PASSWORD_EXAMPLE", "alias-secret"),
        ]);
        let err = resolve_obs_for_url(
            "https://api.example.org",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("GEECTL_OBS_APIKEY_EXAMPLE"));
        assert!(!err.context.contains("alias-secret"));
    }

    #[test]
    fn obs_token_alias_defined_but_unset_names_the_alias_token_var() {
        let map = vars(&[(OBS_APIKEY_VAR, "plain-token")]);
        let err = resolve_obs_for_url(
            "https://api.example.org",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialsNotForwarded);
        assert!(
            err.context.contains("GEECTL_OBS_APIKEY_EXAMPLE"),
            "alias token var name missing from the error"
        );
        // The default's token never leaks into the message.
        assert!(!err.context.contains("plain-token"));
    }

    #[test]
    fn obs_matched_alias_hint_puts_ssh_first_and_qualifies_basic_and_bearer() {
        // The rendered matched-alias hint, whichever path renders
        // it: SSH Signature first (preferred), Basic as a
        // fallback only, Bearer qualified as instance-dependent
        // (api.opensuse.org, the URL this alias points at,
        // rejects it).
        let hint_ok = |context: &str| {
            context.contains(
                "set GEECTL_OBS_USERNAME_EXAMPLE and GEECTL_OBS_SSH_KEY_EXAMPLE \
                 (SSH Signature, preferred); or GEECTL_OBS_USERNAME_EXAMPLE and \
                 GEECTL_OBS_PASSWORD_EXAMPLE (or GEECTL_OBS_PASSWORD_FILE_EXAMPLE) \
                 (Basic, fallback only); (GEECTL_OBS_APIKEY_EXAMPLE \
                 (or GEECTL_OBS_APIKEY_FILE_EXAMPLE) Bearer only on instances \
                 supporting it)",
            )
        };
        // With the default-URL fallback: the alias matches
        // api.opensuse.org, that URL is also the configured
        // default, and nothing is set anywhere.
        let map = vars(&[]);
        let with_fallback = resolve_obs_for_url(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.opensuse.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        // Without the fallback: the alias matches
        // api.opensuse.org, the default is another instance, and
        // the plain credentials set for that default must not
        // forward to it.
        let map = vars(&[(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "secret")]);
        let without_fallback = resolve_obs_for_url(
            "https://api.opensuse.org",
            "https://api.example.org",
            &instances(&[("example", "https://api.opensuse.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(with_fallback.kind(), ErrorKind::MissingCredentials);
        assert_eq!(without_fallback.kind(), ErrorKind::CredentialsNotForwarded);
        assert!(hint_ok(&with_fallback.context) && hint_ok(&without_fallback.context));
        assert!(
            with_fallback
                .context
                .contains("since this URL is also the configured default")
        );
        assert!(!without_fallback.context.contains("secret"));
    }

    #[test]
    fn obs_token_unmatched_url_names_the_alias_token_var() {
        let map = vars(&[(OBS_APIKEY_VAR, "plain-token")]);
        let err = resolve_obs_for_url(
            "https://api.example.org",
            "https://api.opensuse.org",
            &instances(&[]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialsNotForwarded);
        assert!(
            err.context.contains("GEECTL_OBS_APIKEY[_FILE]_<ALIAS>"),
            "alias token var form missing from the error"
        );
        assert!(
            err.context.contains("[instances]"),
            "instances entry missing from the error"
        );
        assert!(!err.context.contains("plain-token"));
    }

    // --- `.env` file tests ---

    #[test]
    fn dotenv_parses_minimal_syntax() {
        let content = "# a comment\n\
            \n\
            GEECTL_OBS_URL=https://api.opensuse.org\n\
            export GEECTL_FORMAT=text\n\
            GEECTL_GITEA_TOKEN='tok en'\n\
            GEECTL_OBS_USERNAME=\"user name\"\n\
            GEECTL_OBS_PASSWORD=secret # trailing comment\n\
            GEECTL_DEBUG=1\n\
            GEECTL_DEBUG=0\n";
        let map = parse_dotenv(content, Path::new(".env")).unwrap();
        assert_eq!(map["GEECTL_OBS_URL"], "https://api.opensuse.org");
        assert_eq!(map["GEECTL_FORMAT"], "text");
        assert_eq!(map["GEECTL_GITEA_TOKEN"], "tok en");
        assert_eq!(map["GEECTL_OBS_USERNAME"], "user name");
        assert_eq!(map["GEECTL_OBS_PASSWORD"], "secret");
        // A duplicate key keeps its last value.
        assert_eq!(map["GEECTL_DEBUG"], "0");
    }

    #[test]
    fn dotenv_ignores_non_geectl_keys() {
        let content = "OTHER=1\n\
            GIT_DIR=/tmp/repo\n\
            https_proxy=http://proxy.example.org:8080\n\
            geectl_lower=bar\n\
            export OTHER=2\n\
            FOO BAR=baz\n";
        // `exportGEECTL_A` is not here: a key glued to `export` is a
        // malformed geectl line, not an ignored key (see
        // `dotenv_glued_export_is_malformed`).
        let map = parse_dotenv(content, Path::new(".env")).unwrap();
        assert!(map.is_empty(), "non-GEECTL keys must be ignored: {map:?}");
    }

    #[test]
    fn dotenv_hash_and_dollar_are_literal() {
        let map = parse_dotenv(
            "GEECTL_A=a#b\nGEECTL_B=\"a#b\"\nGEECTL_C='a$b'\nGEECTL_D=a=b=c\n",
            Path::new(".env"),
        )
        .unwrap();
        // A `#` not preceded by whitespace is part of the value,
        // in and out of quotes; a `$` is never interpolated.
        assert_eq!(map["GEECTL_A"], "a#b");
        assert_eq!(map["GEECTL_B"], "a#b");
        assert_eq!(map["GEECTL_C"], "a$b");
        // The value splits on the first `=` only.
        assert_eq!(map["GEECTL_D"], "a=b=c");
    }

    #[test]
    fn dotenv_export_prefix_accepts_a_tab() {
        let map = parse_dotenv("export\tGEECTL_A=1\n", Path::new(".env")).unwrap();
        assert_eq!(map["GEECTL_A"], "1");
    }

    #[test]
    fn dotenv_tab_before_hash_starts_a_comment() {
        let map = parse_dotenv("GEECTL_A=value\t# comment\n", Path::new(".env")).unwrap();
        assert_eq!(map["GEECTL_A"], "value");
    }

    #[test]
    fn dotenv_hash_after_equals_is_empty() {
        let map =
            parse_dotenv("GEECTL_A=# comment\nGEECTL_B=#comment\n", Path::new(".env")).unwrap();
        assert_eq!(map["GEECTL_A"], "");
        assert_eq!(map["GEECTL_B"], "");
    }

    #[test]
    fn dotenv_trims_whitespace_bom_crlf_and_empty_values() {
        let content = "\u{feff}  GEECTL_A = spaced  \r\n\
            export  GEECTL_B=\"quoted\" # note\r\n\
            GEECTL_C=\r\n\
            GEECTL_D=''\n";
        let map = parse_dotenv(content, Path::new(".env")).unwrap();
        assert_eq!(map["GEECTL_A"], "spaced");
        assert_eq!(map["GEECTL_B"], "quoted");
        assert_eq!(map["GEECTL_C"], "");
        assert_eq!(map["GEECTL_D"], "");
    }

    #[test]
    fn dotenv_line_without_equals_is_a_config_error_naming_file_and_line() {
        let err = parse_dotenv("GEECTL_A=sekrit-value\nGEECTL_B\n", Path::new(".env")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(".env"));
        assert!(err.context.contains("line 2"));
        assert!(!err.context.contains("sekrit-value"));
    }

    #[test]
    fn dotenv_bare_non_geectl_line_is_ignored() {
        let map = parse_dotenv(
            "GEECTL_A=1\nNOT_A_PAIR\nFOO BAR\nexport FOO\nGEECTL_B=2\n",
            Path::new(".env"),
        )
        .unwrap();
        assert_eq!(map["GEECTL_A"], "1");
        assert_eq!(map["GEECTL_B"], "2");
    }

    #[test]
    fn dotenv_bare_geectl_line_is_a_config_error() {
        for bad in [
            "GEECTL_A=1\nGEECTL_B\n",
            // A near-miss typo fails even without `=`.
            "GEECTL_A=1\nGEECFOO\n",
            "GEECTL_A=1\nexportGEECTL_B\n",
        ] {
            let err = parse_dotenv(bad, Path::new(".env")).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError);
            assert!(err.context.contains("line 2"));
        }
    }

    #[test]
    fn dotenv_unterminated_quote_is_a_config_error() {
        let err = parse_dotenv("GEECTL_A=\"abc\n", Path::new(".env")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("line 1"));
        assert!(err.context.contains("unterminated quote"));
        assert!(!err.context.contains("abc"));
    }

    #[test]
    fn dotenv_text_after_a_quoted_value_is_a_config_error() {
        let err = parse_dotenv("GEECTL_A=\"v\" junk\n", Path::new(".env")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("line 1"));
        assert!(err.context.contains("unexpected text after quoted value"));
    }

    #[test]
    fn dotenv_invalid_geectl_key_is_a_config_error() {
        for bad in [
            "GEECTL_FOO-BAR=sekrit\n",
            "GEECTL_=sekrit\n",
            // Near-miss prefixes: a typo for a geectl variable.
            "GEECCTL_FOO=sekrit\n",
            "GEECT_FOO=sekrit\n",
            "GEECTL=sekrit\n",
            "GEECTLX=sekrit\n",
            "GEECTLFOO=sekrit\n",
            "GEEC-FOO=sekrit\n",
        ] {
            let err = parse_dotenv(bad, Path::new(".env")).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError);
            assert!(err.context.contains("line 1"));
            assert!(err.context.contains("invalid variable name"));
            assert!(!err.context.contains("sekrit"));
        }
    }

    #[test]
    fn merge_snapshot_prefers_real_env_over_dotenv() {
        let real = vars(&[("GEECTL_OBS_URL", "https://real.example.org")]);
        let dotenv = vars(&[
            ("GEECTL_OBS_URL", "https://file.example.org"),
            ("GEECTL_FORMAT", "text"),
        ]);
        let map = merge_snapshot(
            &["GEECTL_OBS_URL", "GEECTL_FORMAT", "GEECTL_DEBUG"],
            &real,
            &dotenv,
        );
        assert_eq!(map["GEECTL_OBS_URL"], "https://real.example.org");
        // The file fills only the names the environment leaves unset.
        assert_eq!(map["GEECTL_FORMAT"], "text");
        assert!(!map.contains_key("GEECTL_DEBUG"));
    }

    fn write_dotenv(dir: &tempfile::TempDir, content: &[u8]) -> PathBuf {
        let path = dir.path().join(".env");
        std::fs::write(&path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        path
    }

    #[test]
    fn load_dotenv_at_returns_none_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_dotenv_at(&dir.path().join(".env")).unwrap().is_none());
    }

    #[test]
    fn load_dotenv_at_loads_a_valid_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_dotenv(
            &dir,
            b"GEECTL_OBS_URL=https://api.opensuse.org\nOTHER=ignored\n",
        );
        let map = load_dotenv_at(&path).unwrap().unwrap();
        assert_eq!(map["GEECTL_OBS_URL"], "https://api.opensuse.org");
        assert_eq!(map.len(), 1, "only GEECTL_* keys are honoured");
    }

    #[test]
    #[cfg(unix)]
    fn load_dotenv_at_refuses_a_group_readable_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = write_dotenv(&dir, b"GEECTL_OBS_URL=https://api.opensuse.org\n");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_dotenv_at(&path).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(&path.display().to_string()));
        assert!(err.context.contains("readable by group or other"));
        assert!(!err.context.contains("https://api.opensuse.org"));
    }

    #[test]
    fn load_dotenv_at_reports_a_malformed_file_with_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_dotenv(&dir, b"GEECTL_A=sekrit-value\nGEECTL_B\n");
        let err = load_dotenv_at(&path).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(&path.display().to_string()));
        assert!(err.context.contains("line 2"));
        assert!(!err.context.contains("sekrit-value"));
    }

    #[test]
    #[cfg(unix)]
    fn load_dotenv_at_refuses_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = write_dotenv(&dir, b"GEECTL_A=sekrit-value\n");
        let link = dir.path().join(".env-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = load_dotenv_at(&link).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(&link.display().to_string()));
        assert!(!err.context.contains("sekrit-value"));
    }

    #[test]
    fn load_dotenv_at_rejects_non_utf8_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_dotenv(&dir, b"GEECTL_A=\xff\n");
        let err = load_dotenv_at(&path).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(&path.display().to_string()));
    }

    #[test]
    fn load_dotenv_at_refuses_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let err = load_dotenv_at(dir.path()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(&dir.path().display().to_string()));
    }

    #[test]
    fn load_dotenv_at_refuses_an_oversize_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_dotenv(&dir, &vec![b'x'; MAX_SECRET_FILE_BYTES + 1]);
        let err = load_dotenv_at(&path).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains(&path.display().to_string()));
    }

    #[test]
    fn dotenv_opt_in_requires_the_literal_one() {
        assert!(dotenv_opted_in_from(Some("1")));
        assert!(!dotenv_opted_in_from(None));
        assert!(!dotenv_opted_in_from(Some("")));
        assert!(!dotenv_opted_in_from(Some("0")));
        assert!(!dotenv_opted_in_from(Some("yes")));
    }

    #[test]
    fn dotenv_carries_geectl_keys_spots_assignments_only() {
        assert!(dotenv_carries_geectl_keys("GEECTL_A=1\n"));
        assert!(dotenv_carries_geectl_keys("export GEECTL_A=1\n"));
        assert!(dotenv_carries_geectl_keys("export\tGEECTL_A=1\n"));
        assert!(dotenv_carries_geectl_keys("exportGEECTL_A=1\n"));
        assert!(dotenv_carries_geectl_keys("OTHER=1\nGEECTL_A\n"));
        assert!(!dotenv_carries_geectl_keys("OTHER=1\n"));
        assert!(!dotenv_carries_geectl_keys("# GEECTL_A=1\n"));
        assert!(!dotenv_carries_geectl_keys("GEECTLX=1\n"));
        assert!(!dotenv_carries_geectl_keys(""));
    }

    #[test]
    fn dotenv_glued_export_is_malformed() {
        for bad in ["exportGEECTL_A=1\n", "exportGEEC_A=1\n"] {
            let err = parse_dotenv(bad, Path::new(".env")).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError);
            assert!(err.context.contains("invalid variable name"));
        }
        // The spaced prefix stays valid.
        let map = parse_dotenv("export GEECTL_A=1\n", Path::new(".env")).unwrap();
        assert_eq!(map["GEECTL_A"], "1");
    }

    #[test]
    fn load_dotenv_at_ignores_a_file_without_geectl_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_dotenv(&dir, b"OTHER=1\nBROKEN LINE\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        // No GEECTL_* key: neither the loose mode nor the malformed
        // line matters — the file is not a geectl file.
        assert!(load_dotenv_at(&path).unwrap().is_none());
    }

    // --- `--instance` resolution (issue #407) ---

    #[test]
    fn instance_flag_resolves_the_alias_token() {
        let map = vars(&[("GEECTL_OBS_APIKEY_EXAMPLE", "alias-token")]);
        let creds = resolve_obs_for_instance(
            "example",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Bearer { ref token } if token == "alias-token"));
    }

    #[test]
    fn instance_flag_prefers_the_token_when_both_kinds_set() {
        let map = vars(&[
            ("GEECTL_OBS_APIKEY_EXAMPLE", "alias-token"),
            ("GEECTL_OBS_USERNAME_EXAMPLE", "alias-user"),
            ("GEECTL_OBS_PASSWORD_EXAMPLE", "alias-secret"),
        ]);
        let creds = resolve_obs_for_instance(
            "example",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Credentials::Bearer { ref token } if token == "alias-token"));
    }

    #[test]
    fn instance_flag_never_borrows_another_instances_keys() {
        // Plain credentials are set, and a different alias's
        // variables are set; neither may serve the flagged instance.
        let map = vars(&[
            (OBS_USERNAME_VAR, "plain-user"),
            (OBS_PASSWORD_VAR, "plain-secret"),
            ("GEECTL_OBS_USERNAME_OTHER", "other-user"),
            ("GEECTL_OBS_PASSWORD_OTHER", "other-secret"),
        ]);
        let err = resolve_obs_for_instance(
            "example",
            "https://api.opensuse.org",
            &instances(&[
                ("example", "https://api.example.org"),
                ("other", "https://other.example.org"),
            ]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(err.context.contains("example"));
        assert!(err.context.contains("GEECTL_OBS_USERNAME_EXAMPLE"));
        assert!(!err.context.contains("plain-user"));
        assert!(!err.context.contains("other-user"));
        assert!(!err.context.contains("plain-secret"));
        assert!(!err.context.contains("other-secret"));
    }

    #[test]
    fn instance_flag_with_nothing_configured_fails_closed() {
        let map = vars(&[]);
        let err = resolve_obs_for_instance(
            "example",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(err.context.contains("example"));
        assert!(err.context.contains("GEECTL_OBS_USERNAME_EXAMPLE"));
    }

    #[test]
    fn optional_instance_credentials_are_none_when_the_alias_sets_nothing() {
        // The status-display form: no alias variable set reads as
        // unconfigured, even with plain credentials configured —
        // the plain credentials belong to the default instance and
        // are never borrowed for the flagged alias.
        let map = vars(&[(OBS_APIKEY_VAR, "plain-token")]);
        let creds = resolve_obs_for_instance_optional(
            "example",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(creds.is_none());
    }

    #[test]
    fn optional_instance_credentials_resolve_the_alias_token_when_set() {
        let map = vars(&[("GEECTL_OBS_APIKEY_EXAMPLE", "alias-token")]);
        let creds = resolve_obs_for_instance_optional(
            "example",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Some(Credentials::Bearer { ref token }) if token == "alias-token"));
    }

    #[test]
    fn optional_instance_credentials_prefer_the_token_when_both_kinds_set() {
        // The token contract, in the optional form: a token and a
        // Basic pair set for one alias resolve to the token.
        let map = vars(&[
            ("GEECTL_OBS_APIKEY_EXAMPLE", "alias-token"),
            ("GEECTL_OBS_USERNAME_EXAMPLE", "alice"),
        ]);
        let creds = resolve_obs_for_instance_optional(
            "example",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(creds, Some(Credentials::Bearer { ref token }) if token == "alias-token"));
    }

    #[test]
    fn optional_instance_credentials_fail_closed_on_a_half_configured_alias() {
        // A misconfigured alias still fails closed in the optional
        // form: a username with no password and no token is a
        // misconfiguration, not an absence.
        let map = vars(&[("GEECTL_OBS_USERNAME_EXAMPLE", "alice")]);
        let err = resolve_obs_for_instance_optional(
            "example",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("GEECTL_OBS_USERNAME_EXAMPLE"));
    }

    #[test]
    fn instance_flag_unknown_alias_names_the_known_aliases() {
        let map = vars(&[]);
        let err = resolve_obs_for_instance(
            "missing",
            "https://api.opensuse.org",
            &instances(&[("example", "https://api.example.org")]),
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("missing"));
        assert!(err.context.contains("example"));
    }

    // --- Resolved-credential descriptor tests ---

    fn obs_descriptor(
        map: &HashMap<String, String>,
        secret_files: &HashMap<PathBuf, String>,
        key_files: &HashMap<PathBuf, String>,
    ) -> Result<ResolvedCredential, GeectlError> {
        resolve_obs_for_url_descriptor(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &[],
            &lookup(map),
            &reader(secret_files),
            &opener(key_files, Some(0o100600)),
        )
    }

    /// The spelling a descriptor carries for a configured
    /// path: absolutized at resolution, so a rooted unix
    /// spelling gains the current drive on Windows.
    fn absolute(path: &str) -> PathBuf {
        std::path::absolute(path).unwrap()
    }

    #[test]
    fn obs_descriptor_precedence_table_names_winning_form_only() {
        // (env, secret files, key files, form, source var,
        // username var, file path, fingerprint)
        type Row = (
            Vec<(&'static str, &'static str)>,
            Vec<(&'static str, &'static str)>,
            Vec<(&'static str, &'static str)>,
            CredentialForm,
            &'static str,
            Option<&'static str>,
            Option<&'static str>,
            Option<&'static str>,
        );
        let rows: Vec<Row> = vec![
            (
                vec![
                    (OBS_USERNAME_VAR, "alice"),
                    (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
                    (OBS_APIKEY_VAR, "losing-token"),
                ],
                vec![],
                vec![],
                CredentialForm::ObsSignature,
                OBS_SSH_KEY_VAR,
                Some(OBS_USERNAME_VAR),
                None,
                Some(TEST_FINGERPRINT),
            ),
            (
                vec![
                    (OBS_USERNAME_VAR, "alice"),
                    (OBS_SSH_KEY_VAR, "/run/secrets/obs-key"),
                    (OBS_APIKEY_FILE_VAR, "/run/secrets/losing-token"),
                ],
                vec![("/run/secrets/losing-token", "losing-token")],
                vec![(
                    "/run/secrets/obs-key",
                    "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----",
                )],
                CredentialForm::ObsSignature,
                OBS_SSH_KEY_VAR,
                Some(OBS_USERNAME_VAR),
                Some("/run/secrets/obs-key"),
                None,
            ),
            (
                vec![
                    (OBS_USERNAME_VAR, "alice"),
                    (OBS_PASSWORD_VAR, "losing-password"),
                    (OBS_APIKEY_VAR, "winning-token"),
                ],
                vec![],
                vec![],
                CredentialForm::ObsBearer,
                OBS_APIKEY_VAR,
                None,
                None,
                None,
            ),
            (
                vec![
                    (OBS_USERNAME_VAR, "alice"),
                    (OBS_PASSWORD_VAR, "losing-password"),
                    (OBS_APIKEY_FILE_VAR, "/run/secrets/obs-token"),
                ],
                vec![("/run/secrets/obs-token", "winning-token")],
                vec![],
                CredentialForm::ObsBearer,
                OBS_APIKEY_FILE_VAR,
                None,
                Some("/run/secrets/obs-token"),
                None,
            ),
            (
                vec![(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "pw")],
                vec![],
                vec![],
                CredentialForm::ObsBasic,
                OBS_PASSWORD_VAR,
                Some(OBS_USERNAME_VAR),
                None,
                None,
            ),
            (
                vec![
                    (OBS_USERNAME_VAR, "alice"),
                    (OBS_PASSWORD_FILE_VAR, "/run/secrets/obs-password"),
                ],
                vec![("/run/secrets/obs-password", "pw")],
                vec![],
                CredentialForm::ObsBasic,
                OBS_PASSWORD_FILE_VAR,
                Some(OBS_USERNAME_VAR),
                Some("/run/secrets/obs-password"),
                None,
            ),
        ];
        for (env, secret, key, form, source, login_var, file_path, fingerprint) in rows {
            let descriptor = obs_descriptor(&vars(&env), &files(&secret), &files(&key)).unwrap();
            assert_eq!(descriptor.effective_scope(), &CredentialScope::Plain);
            assert_eq!(descriptor.winning_form(), form);
            assert_eq!(descriptor.source_var(), source);
            assert_eq!(descriptor.username_var(), login_var);
            assert_eq!(
                descriptor.file_path(),
                file_path.map(absolute).as_deref(),
                "{descriptor:?}"
            );
            assert_eq!(descriptor.key_fingerprint(), fingerprint);
            // Winning form only: the source list is the username
            // variable (when the form carries one) plus the one
            // winning source variable, never a losing form's,
            // plus the agent socket variable when signing
            // depends on the agent (the fingerprint row).
            let mut expected: Vec<&str> = login_var.into_iter().collect();
            expected.push(source);
            if fingerprint.is_some() {
                expected.push(SSH_AGENT_SOCKET_VAR);
            }
            assert_eq!(descriptor.source_vars(), expected);
            let rendered = format!("{descriptor:?}");
            assert!(!rendered.contains("losing-"), "{rendered}");
            assert!(!rendered.contains("winning-"), "{rendered}");
        }
    }

    #[test]
    fn obs_descriptor_alias_scope_shadows_plain_and_plain_serves_default() {
        let table = instances(&[("example", "https://api.opensuse.org")]);
        // Any alias variable set selects the alias scope
        // wholesale, even when the alias URL is also the
        // default and the plain scope carries a credential.
        let map = vars(&[
            (OBS_USERNAME_VAR, "plain-user"),
            (OBS_PASSWORD_VAR, "plain-pw"),
            ("GEECTL_OBS_APIKEY_EXAMPLE", "alias-token"),
        ]);
        let descriptor = resolve_obs_for_url_descriptor(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &table,
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert_eq!(
            descriptor.effective_scope(),
            &CredentialScope::Alias("example".to_string())
        );
        assert_eq!(descriptor.winning_form(), CredentialForm::ObsBearer);
        assert_eq!(descriptor.source_var(), "GEECTL_OBS_APIKEY_EXAMPLE");
        assert_eq!(descriptor.username_var(), None);

        // The alias scope empty and its URL also the default:
        // the plain scope is the effective scope.
        let map = vars(&[(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "pw")]);
        let descriptor = resolve_obs_for_url_descriptor(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &table,
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert_eq!(descriptor.effective_scope(), &CredentialScope::Plain);
        assert_eq!(descriptor.winning_form(), CredentialForm::ObsBasic);

        // The --instance and per-call entry points select the
        // same alias scope.
        let map = vars(&[
            ("GEECTL_OBS_USERNAME_EXAMPLE", "alice"),
            ("GEECTL_OBS_PASSWORD_FILE_EXAMPLE", "/run/secrets/alias-pw"),
        ]);
        let secret = files(&[("/run/secrets/alias-pw", "pw")]);
        for descriptor in [
            resolve_obs_for_instance_descriptor(
                "example",
                "https://api.opensuse.org",
                &table,
                &lookup(&map),
                &reader(&secret),
                &opener(&empty_files(), Some(0o100600)),
            )
            .unwrap(),
            resolve_for_call_descriptor(
                "https://api.opensuse.org",
                "https://api.opensuse.org",
                Some("example"),
                &table,
                &lookup(&map),
                &reader(&secret),
                &opener(&empty_files(), Some(0o100600)),
            )
            .unwrap(),
        ] {
            assert_eq!(
                descriptor.effective_scope(),
                &CredentialScope::Alias("example".to_string())
            );
            assert_eq!(descriptor.source_var(), "GEECTL_OBS_PASSWORD_FILE_EXAMPLE");
            assert_eq!(
                descriptor.username_var(),
                Some("GEECTL_OBS_USERNAME_EXAMPLE")
            );
            assert_eq!(
                descriptor.file_path(),
                Some(absolute("/run/secrets/alias-pw").as_path())
            );
        }
    }

    #[test]
    fn obs_descriptor_missing_blank_and_conflicting_credentials_fail_closed() {
        let empty = vars(&[]);
        let err = obs_descriptor(&empty, &empty_files(), &empty_files()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        let none = resolve_obs_for_url_optional_descriptor(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &[],
            &lookup(&empty),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert_eq!(none, None);

        // Set but blank is a misconfiguration, not absence: it
        // fails closed as ConfigError and never falls through
        // to a lower-precedence form.
        for env in [
            vec![(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "")],
            vec![
                (OBS_APIKEY_VAR, "  "),
                (OBS_USERNAME_VAR, "alice"),
                (OBS_PASSWORD_VAR, "pw"),
            ],
            vec![(OBS_USERNAME_VAR, ""), (OBS_SSH_KEY_VAR, TEST_FINGERPRINT)],
        ] {
            let err = obs_descriptor(&vars(&env), &empty_files(), &empty_files()).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{env:?}");
        }

        // A password beside an SSH key is refused, never
        // described as either form.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
            (OBS_PASSWORD_VAR, "pw"),
        ]);
        let err = obs_descriptor(&map, &empty_files(), &empty_files()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);

        // Credentials for the default are never described for
        // another instance.
        let map = vars(&[(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "pw")]);
        let err = resolve_obs_for_url_descriptor(
            "https://obs.example.org",
            "https://api.opensuse.org",
            &[],
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialsNotForwarded);
    }

    #[test]
    fn obs_basic_descriptor_and_paired_resolution_agree_with_credentials() {
        // Basic-only mode describes the Basic pair even when a
        // Bearer token outranks it in general mode, and
        // refuses an SSH key instead of describing Signature.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_PASSWORD_VAR, "pw"),
            (OBS_APIKEY_VAR, "tok"),
        ]);
        let descriptor = resolve_obs_basic_for_url_descriptor(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &[],
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert_eq!(descriptor.winning_form(), CredentialForm::ObsBasic);
        assert_eq!(descriptor.source_var(), OBS_PASSWORD_VAR);

        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
        ]);
        let err = resolve_obs_basic_for_url_descriptor(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &[],
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);

        // The paired entry point returns the credential and
        // the descriptor of that same resolution.
        let map = vars(&[(OBS_APIKEY_FILE_VAR, "/run/secrets/obs-token")]);
        let secret = files(&[("/run/secrets/obs-token", "paired-token-secret")]);
        let (credentials, descriptor) = resolve_obs_for_url_with_descriptor(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &[],
            &lookup(&map),
            &reader(&secret),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap();
        assert!(matches!(credentials, Credentials::Bearer { .. }));
        assert_eq!(descriptor.winning_form(), CredentialForm::ObsBearer);
        assert_eq!(descriptor.source_var(), OBS_APIKEY_FILE_VAR);
        assert_eq!(
            descriptor.file_path(),
            Some(absolute("/run/secrets/obs-token").as_path())
        );
    }

    #[test]
    fn descriptor_debug_and_serialization_carry_no_secret() {
        // Distinctive secret values in every form: neither the
        // Debug rendering nor the serialized form may carry
        // one, nor the username value.
        type Case = (
            Vec<(&'static str, &'static str)>,
            Vec<(&'static str, &'static str)>,
            &'static str,
        );
        let cases: Vec<Case> = vec![
            (
                vec![
                    (OBS_USERNAME_VAR, "alice-distinctive"),
                    (OBS_PASSWORD_VAR, "basic-secret-distinctive"),
                ],
                vec![],
                "basic-secret-distinctive",
            ),
            (
                vec![
                    (OBS_USERNAME_VAR, "alice-distinctive"),
                    (OBS_PASSWORD_FILE_VAR, "/run/secrets/pw"),
                ],
                vec![("/run/secrets/pw", "file-secret-distinctive")],
                "file-secret-distinctive",
            ),
            (
                vec![(OBS_APIKEY_VAR, "bearer-secret-distinctive")],
                vec![],
                "bearer-secret-distinctive",
            ),
        ];
        for (env, secret, value) in cases {
            let descriptor = obs_descriptor(&vars(&env), &files(&secret), &empty_files()).unwrap();
            let debug = format!("{descriptor:?}");
            let json = serde_json::to_string(&descriptor).unwrap();
            for rendered in [&debug, &json] {
                assert!(!rendered.contains(value), "{rendered}");
                assert!(!rendered.contains("alice-distinctive"), "{rendered}");
            }
            // The serialized form round-trips to the same
            // descriptor: it is the whole value, no hidden field.
            let back: ResolvedCredential = serde_json::from_str(&json).unwrap();
            assert_eq!(back, descriptor);
        }
        // Exact rendering of one descriptor, so a new field
        // cannot leak unnoticed.
        let map = vars(&[(OBS_APIKEY_VAR, "tok")]);
        let descriptor = obs_descriptor(&map, &empty_files(), &empty_files()).unwrap();
        assert_eq!(
            format!("{descriptor:?}"),
            "ResolvedCredential { version: 1, effective_scope: Plain, \
             winning_form: ObsBearer, source_var: CredentialSourceVar { \
             name: \"GEECTL_OBS_APIKEY\", origin: CallerSupplied }, \
             username_var: None, file_path: None, key_fingerprint: None, \
             key_kind: None }"
        );
    }

    #[test]
    fn gitea_descriptor_scope_and_source_table() {
        const GITEA: &str = "https://src.opensuse.org";
        const CUSTOM: &str = "https://gitea.example.org";
        // Plain token from the environment.
        let map = vars(&[(GITEA_TOKEN_VAR, "gitea-secret-distinctive")]);
        let descriptor = resolve_gitea_bearer_for_url_descriptor(
            GITEA,
            GITEA,
            &[],
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap();
        assert_eq!(descriptor.effective_scope(), &CredentialScope::Plain);
        assert_eq!(descriptor.winning_form(), CredentialForm::GiteaBearer);
        assert_eq!(descriptor.source_var(), GITEA_TOKEN_VAR);
        assert_eq!(descriptor.username_var(), None);
        assert_eq!(descriptor.file_path(), None);
        assert_eq!(descriptor.source_vars(), vec![GITEA_TOKEN_VAR]);
        let rendered = format!("{descriptor:?}");
        assert!(!rendered.contains("gitea-secret-distinctive"), "{rendered}");
        let json = serde_json::to_string(&descriptor).unwrap();
        assert!(!json.contains("gitea-secret-distinctive"), "{json}");

        // Plain token from a file, paired with the credential
        // of the same resolution.
        let map = vars(&[(GITEA_TOKEN_FILE_VAR, "/run/secrets/gitea-token")]);
        let secret = files(&[("/run/secrets/gitea-token", "file-token")]);
        let (credentials, descriptor) = resolve_gitea_bearer_for_url_with_descriptor(
            GITEA,
            GITEA,
            &[],
            &lookup(&map),
            &reader(&secret),
        )
        .unwrap();
        assert!(matches!(credentials, Credentials::Bearer { .. }));
        assert_eq!(descriptor.source_var(), GITEA_TOKEN_FILE_VAR);
        assert_eq!(
            descriptor.file_path(),
            Some(absolute("/run/secrets/gitea-token").as_path())
        );

        // A matching alias carrying a token shadows the plain
        // scope wholesale; an empty alias on the default URL
        // leaves the plain scope effective.
        let table = instances(&[("example", GITEA)]);
        let map = vars(&[
            (GITEA_TOKEN_VAR, "plain-token"),
            (
                "GEECTL_GITEA_TOKEN_FILE_EXAMPLE",
                "/run/secrets/alias-token",
            ),
        ]);
        let secret = files(&[("/run/secrets/alias-token", "alias-token")]);
        let descriptor = resolve_gitea_bearer_for_url_descriptor(
            GITEA,
            GITEA,
            &table,
            &lookup(&map),
            &reader(&secret),
        )
        .unwrap();
        assert_eq!(
            descriptor.effective_scope(),
            &CredentialScope::Alias("example".to_string())
        );
        assert_eq!(descriptor.source_var(), "GEECTL_GITEA_TOKEN_FILE_EXAMPLE");
        assert_eq!(
            descriptor.file_path(),
            Some(absolute("/run/secrets/alias-token").as_path())
        );

        let map = vars(&[(GITEA_TOKEN_VAR, "plain-token")]);
        let descriptor = resolve_gitea_bearer_for_url_descriptor(
            GITEA,
            GITEA,
            &table,
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap();
        assert_eq!(descriptor.effective_scope(), &CredentialScope::Plain);

        // The --instance entry point describes the alias
        // scope only, never the plain token.
        let map = vars(&[
            (GITEA_TOKEN_VAR, "plain-token"),
            ("GEECTL_GITEA_TOKEN_EXAMPLE", "alias-token"),
        ]);
        let descriptor = resolve_gitea_for_instance_descriptor(
            "example",
            &table,
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap();
        assert_eq!(
            descriptor.effective_scope(),
            &CredentialScope::Alias("example".to_string())
        );
        assert_eq!(descriptor.source_var(), "GEECTL_GITEA_TOKEN_EXAMPLE");

        // Missing, blank, and never-forwarded fail closed
        // exactly as the credential resolution does.
        let empty = vars(&[]);
        let err = resolve_gitea_bearer_for_url_descriptor(
            GITEA,
            GITEA,
            &[],
            &lookup(&empty),
            &reader(&empty_files()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert_eq!(
            resolve_gitea_bearer_for_url_optional_descriptor(
                GITEA,
                GITEA,
                &[],
                &lookup(&empty),
                &reader(&empty_files()),
            )
            .unwrap(),
            None
        );
        let map = vars(&[(GITEA_TOKEN_VAR, "")]);
        let err = resolve_gitea_bearer_for_url_descriptor(
            GITEA,
            GITEA,
            &[],
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        let map = vars(&[(GITEA_TOKEN_VAR, "plain-token")]);
        let err = resolve_gitea_bearer_for_url_descriptor(
            CUSTOM,
            GITEA,
            &[],
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::CredentialsNotForwarded);
    }

    #[test]
    fn gitea_ssh_key_descriptor_names_the_winning_scope() {
        let table = instances(&[("example", "https://gitea.example.org")]);
        let key = files(&[(
            "/run/secrets/gitea-key",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----",
        )]);
        // The alias variable wins when set.
        let map = vars(&[
            (GITEA_SSH_KEY_VAR, "/run/secrets/plain-key"),
            ("GEECTL_GITEA_SSH_KEY_EXAMPLE", "/run/secrets/gitea-key"),
        ]);
        let descriptor = resolve_gitea_ssh_key_for_instance_descriptor(
            "example",
            &table,
            &lookup(&map),
            &opener(&key, Some(0o100600)),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            descriptor.effective_scope(),
            &CredentialScope::Alias("example".to_string())
        );
        assert_eq!(descriptor.winning_form(), CredentialForm::GiteaSshKey);
        assert_eq!(descriptor.source_var(), "GEECTL_GITEA_SSH_KEY_EXAMPLE");
        assert_eq!(
            descriptor.file_path(),
            Some(absolute("/run/secrets/gitea-key").as_path())
        );

        // An alias without its own key falls back to the
        // plain key, and the descriptor says so: the
        // effective scope is Plain, not the alias.
        let map = vars(&[(GITEA_SSH_KEY_VAR, "/run/secrets/gitea-key")]);
        let descriptor = resolve_gitea_ssh_key_for_instance_descriptor(
            "example",
            &table,
            &lookup(&map),
            &opener(&key, Some(0o100600)),
        )
        .unwrap()
        .unwrap();
        assert_eq!(descriptor.effective_scope(), &CredentialScope::Plain);
        assert_eq!(descriptor.source_var(), GITEA_SSH_KEY_VAR);

        // The plain source descriptor, and absence.
        let descriptor =
            resolve_gitea_ssh_key_descriptor(&lookup(&map), &opener(&key, Some(0o100600)))
                .unwrap()
                .unwrap();
        assert_eq!(descriptor.effective_scope(), &CredentialScope::Plain);
        assert_eq!(descriptor.winning_form(), CredentialForm::GiteaSshKey);
        let empty = vars(&[]);
        assert_eq!(
            resolve_gitea_ssh_key_descriptor(&lookup(&empty), &opener(&key, Some(0o100600)))
                .unwrap(),
            None
        );
        assert_eq!(
            resolve_gitea_ssh_key_for_instance_descriptor(
                "example",
                &table,
                &lookup(&empty),
                &opener(&key, Some(0o100600)),
            )
            .unwrap(),
            None
        );

        // A set-but-misconfigured alias key fails closed,
        // never falling back to the plain key.
        let map = vars(&[
            (GITEA_SSH_KEY_VAR, "/run/secrets/gitea-key"),
            ("GEECTL_GITEA_SSH_KEY_EXAMPLE", "/run/secrets/missing-key"),
        ]);
        let err = resolve_gitea_ssh_key_for_instance_descriptor(
            "example",
            &table,
            &lookup(&map),
            &opener(&key, Some(0o100600)),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
    }

    #[test]
    fn scm_token_descriptor_names_its_source_without_the_secret() {
        let map = vars(&[(SCM_TOKEN_VAR, "scm-secret-distinctive")]);
        let descriptor = resolve_scm_token_descriptor(&lookup(&map), &reader(&empty_files()))
            .unwrap()
            .unwrap();
        assert_eq!(descriptor.effective_scope(), &CredentialScope::Plain);
        assert_eq!(descriptor.winning_form(), CredentialForm::ScmToken);
        assert_eq!(descriptor.source_var(), SCM_TOKEN_VAR);
        assert_eq!(descriptor.file_path(), None);
        for rendered in [
            format!("{descriptor:?}"),
            serde_json::to_string(&descriptor).unwrap(),
        ] {
            assert!(!rendered.contains("scm-secret-distinctive"), "{rendered}");
        }

        let map = vars(&[(SCM_TOKEN_FILE_VAR, "/run/secrets/scm-token")]);
        let secret = files(&[("/run/secrets/scm-token", "file-token")]);
        let descriptor = resolve_scm_token_descriptor(&lookup(&map), &reader(&secret))
            .unwrap()
            .unwrap();
        assert_eq!(descriptor.source_var(), SCM_TOKEN_FILE_VAR);
        assert_eq!(
            descriptor.file_path(),
            Some(absolute("/run/secrets/scm-token").as_path())
        );

        let empty = vars(&[]);
        assert_eq!(
            resolve_scm_token_descriptor(&lookup(&empty), &reader(&empty_files())).unwrap(),
            None
        );
        // Both sources set, and a blank token, fail closed.
        for env in [
            vec![
                (SCM_TOKEN_VAR, "tok"),
                (SCM_TOKEN_FILE_VAR, "/run/secrets/x"),
            ],
            vec![(SCM_TOKEN_VAR, "  ")],
        ] {
            let err = resolve_scm_token_descriptor(&lookup(&vars(&env)), &reader(&empty_files()))
                .unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{env:?}");
        }
    }

    #[test]
    fn descriptor_read_back_rejects_forged_inconsistent_fields() {
        // Read-back shape validation refuses a form/scope/
        // source combination no resolver produces. It does
        // not make a stored descriptor trusted: a consistent
        // forgery reads back (next test), so passthrough and
        // mount must re-resolve live.
        let map = vars(&[(OBS_APIKEY_VAR, "tok")]);
        let valid = resolve_obs_bearer_descriptor(&lookup(&map), &reader(&empty_files()))
            .unwrap()
            .unwrap();
        let valid_json = serde_json::to_value(&valid).unwrap();
        // The unmutated form reads back.
        let back: ResolvedCredential = serde_json::from_value(valid_json.clone()).unwrap();
        assert_eq!(back, valid);

        let mutations: Vec<(&str, serde_json::Value)> = {
            let mut rows: Vec<(&str, serde_json::Value)> = Vec::new();
            let mut add = |name: &'static str, mutate: &dyn Fn(&mut serde_json::Value)| {
                let mut value = valid_json.clone();
                mutate(&mut value);
                rows.push((name, value));
            };
            add("arbitrary source var", &|v| {
                v["source_var"]["name"] = "AWS_SECRET_ACCESS_KEY".into()
            });
            add("other form's source var", &|v| {
                v["source_var"]["name"] = "GEECTL_OBS_PASSWORD".into()
            });
            add("alias source var in plain scope", &|v| {
                v["source_var"]["name"] = "GEECTL_OBS_APIKEY_EXAMPLE".into()
            });
            add(
                "username on a token form",
                &|v| {
                    v["username_var"] =
                        serde_json::json!({"name": "GEECTL_OBS_USERNAME", "origin": "process-env"})
                },
            );
            add("file on a value source", &|v| {
                v["file_path"] = absolute("/etc/shadow").to_str().unwrap().into()
            });
            add("fingerprint on a token form", &|v| {
                v["key_fingerprint"] = TEST_FINGERPRINT.into()
            });
            add("key kind on a token form", &|v| {
                v["key_kind"] = "private-key-file".into()
            });
            add("unknown version", &|v| v["version"] = 2.into());
            add("unknown field", &|v| v["extra"] = true.into());
            add("reserved alias", &|v| {
                v["effective_scope"] = serde_json::json!({"alias": "file"});
                v["source_var"]["name"] = "GEECTL_OBS_APIKEY_FILE".into();
                v["file_path"] = absolute("/run/secrets/token").to_str().unwrap().into();
            });
            rows
        };
        for (name, forged) in mutations {
            assert!(
                serde_json::from_value::<ResolvedCredential>(forged).is_err(),
                "{name} must be refused on read-back"
            );
        }

        // A file-backed descriptor forged to a relative path
        // or to no file is refused; the genuine one
        // (absolutized at resolution) reads back.
        let map = vars(&[(OBS_APIKEY_FILE_VAR, "/run/secrets/token")]);
        let secret = files(&[("/run/secrets/token", "tok")]);
        let valid = resolve_obs_bearer_descriptor(&lookup(&map), &reader(&secret))
            .unwrap()
            .unwrap();
        let valid_json = serde_json::to_value(&valid).unwrap();
        let back: ResolvedCredential = serde_json::from_value(valid_json.clone()).unwrap();
        assert_eq!(back, valid);
        for (name, mutate) in [
            ("relative file path", "/run/secrets/token"),
            ("missing file path", ""),
        ] {
            let mut forged = valid_json.clone();
            if mutate.is_empty() {
                forged["file_path"] = serde_json::Value::Null;
            } else {
                forged["file_path"] = "secrets/token".into();
            }
            assert!(
                serde_json::from_value::<ResolvedCredential>(forged).is_err(),
                "{name} must be refused on read-back"
            );
        }

        // A Signature descriptor forged across key kinds:
        // fingerprint kind with a file, private kind with a
        // fingerprint, and a malformed fingerprint.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
        ]);
        let valid = obs_descriptor(&map, &empty_files(), &empty_files()).unwrap();
        let valid_json = serde_json::to_value(&valid).unwrap();
        let back: ResolvedCredential = serde_json::from_value(valid_json.clone()).unwrap();
        assert_eq!(back, valid);
        for name in ["file beside fingerprint", "private kind", "bad fingerprint"] {
            let mut forged = valid_json.clone();
            match name {
                "file beside fingerprint" => {
                    forged["file_path"] = absolute("/etc/shadow").to_str().unwrap().into()
                }
                "private kind" => forged["key_kind"] = "private-key-file".into(),
                _ => forged["key_fingerprint"] = "SHA256:not-a-fingerprint".into(),
            }
            assert!(
                serde_json::from_value::<ResolvedCredential>(forged).is_err(),
                "{name} must be refused on read-back"
            );
        }
    }

    #[test]
    fn descriptor_read_back_accepts_consistent_forgery_so_it_is_untrusted() {
        // Shape validation cannot distinguish a consistent
        // forgery from a genuine descriptor: another alias's
        // variables and an arbitrary absolute file path are
        // exactly what a resolver produces for that alias or
        // file. Both read back accepted, passthrough set and
        // file path naming the forged targets — which is why
        // a read-back descriptor is a report/fingerprint,
        // never an authorization to pass through or mount,
        // and consumers re-resolve live first.
        let forged_file: ResolvedCredential = serde_json::from_value(serde_json::json!({
            "version": 1,
            "effective_scope": "plain",
            "winning_form": "obs-basic",
            "source_var": {"name": "GEECTL_OBS_PASSWORD_FILE", "origin": "process-env"},
            "username_var": {"name": "GEECTL_OBS_USERNAME", "origin": "process-env"},
            "file_path": absolute("/etc/shadow").to_str().unwrap(),
            "key_fingerprint": null,
            "key_kind": null,
        }))
        .unwrap();
        assert_eq!(
            forged_file.file_path(),
            Some(absolute("/etc/shadow").as_path())
        );

        let forged_alias: ResolvedCredential = serde_json::from_value(serde_json::json!({
            "version": 1,
            "effective_scope": {"alias": "other"},
            "winning_form": "obs-basic",
            "source_var": {"name": "GEECTL_OBS_PASSWORD_OTHER", "origin": "dotenv"},
            "username_var": {"name": "GEECTL_OBS_USERNAME_OTHER", "origin": "dotenv"},
            "file_path": null,
            "key_fingerprint": null,
            "key_kind": null,
        }))
        .unwrap();
        assert_eq!(
            forged_alias.source_vars(),
            vec!["GEECTL_OBS_USERNAME_OTHER", "GEECTL_OBS_PASSWORD_OTHER"]
        );

        // A standalone source variable read back on its own
        // is equally forgeable: any credential-shaped name
        // (or the agent socket variable) passes.
        for name in ["GEECTL_OBS_PASSWORD_OTHER", SSH_AGENT_SOCKET_VAR] {
            let var: CredentialSourceVar = serde_json::from_value(serde_json::json!({
                "name": name,
                "origin": "process-env",
            }))
            .unwrap();
            assert_eq!(var.name(), name);
        }
    }

    #[test]
    fn descriptor_file_path_round_trips_control_chars() {
        // A secret file whose name carries a control
        // character is legal and a resolver can describe it;
        // the descriptor must round-trip its own
        // serialization instead of failing its read-back.
        let descriptor = ResolvedCredential::new(
            CredentialScope::Plain,
            CredentialForm::ObsBasic,
            OBS_PASSWORD_FILE_VAR.to_string(),
            Some(OBS_USERNAME_VAR.to_string()),
            Some(PathBuf::from("/run/secrets/pass\nword")),
            None,
            None,
        );
        let back: ResolvedCredential =
            serde_json::from_str(&serde_json::to_string(&descriptor).unwrap()).unwrap();
        assert_eq!(back, descriptor);

        // A non-UTF-8 path (a non-UTF-8 working directory
        // absolutized onto a relative source) cannot be
        // serialized in a text format: JSON serialization
        // fails closed rather than lossy-converting, so
        // such a descriptor is live-only.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let path = PathBuf::from(std::ffi::OsString::from_vec(
                b"/run/secrets/pass\xffword".to_vec(),
            ));
            let descriptor = ResolvedCredential::new(
                CredentialScope::Plain,
                CredentialForm::ObsBasic,
                OBS_PASSWORD_FILE_VAR.to_string(),
                Some(OBS_USERNAME_VAR.to_string()),
                Some(path),
                None,
                None,
            );
            assert!(serde_json::to_string(&descriptor).is_err());
        }
    }

    #[test]
    fn descriptor_file_path_is_absolute_for_relative_source() {
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_PASSWORD_FILE_VAR, "secrets/obs-password"),
        ]);
        let secret = files(&[("secrets/obs-password", "pw")]);
        let descriptor = obs_descriptor(&map, &secret, &empty_files()).unwrap();
        assert!(
            descriptor.file_path().is_some_and(Path::is_absolute),
            "{descriptor:?}"
        );
    }

    #[test]
    fn descriptor_origins_distinguish_process_env_from_dotenv() {
        // The snapshot merge records where each value came
        // from: the process environment wins, `.env` fills
        // only unset names, and the descriptor stamped from
        // that snapshot carries the origins — a `.env`-only
        // credential is not described as process-environment
        // passthrough, and the two supplies fingerprint
        // differently.
        let real = vars(&[(OBS_USERNAME_VAR, "alice")]);
        let dotenv = vars(&[
            (OBS_USERNAME_VAR, "dotenv-alice"),
            (OBS_PASSWORD_VAR, "dotenv-pw"),
        ]);
        let snapshot =
            merge_snapshot_with_origins(&[OBS_USERNAME_VAR, OBS_PASSWORD_VAR], &real, &dotenv);
        assert_eq!(snapshot.values[OBS_USERNAME_VAR], "alice");
        assert_eq!(
            snapshot.origins[OBS_USERNAME_VAR],
            CredentialVarOrigin::ProcessEnv
        );
        assert_eq!(
            snapshot.origins[OBS_PASSWORD_VAR],
            CredentialVarOrigin::Dotenv
        );

        let (credentials, descriptor) = snapshot.stamped(
            resolve_obs_basic_with_descriptor(&lookup(&snapshot.values), &reader(&empty_files()))
                .unwrap()
                .unwrap(),
        );
        assert!(matches!(credentials, Credentials::Basic { .. }));
        assert_eq!(
            descriptor.username_var_origin(),
            Some(CredentialVarOrigin::ProcessEnv)
        );
        assert_eq!(descriptor.source_var_origin(), CredentialVarOrigin::Dotenv);
        let passthrough = descriptor.passthrough_vars();
        assert_eq!(passthrough.len(), 2);
        assert_eq!(passthrough[0].name(), OBS_USERNAME_VAR);
        assert_eq!(passthrough[0].origin(), CredentialVarOrigin::ProcessEnv);
        assert_eq!(passthrough[1].name(), OBS_PASSWORD_VAR);
        assert_eq!(passthrough[1].origin(), CredentialVarOrigin::Dotenv);

        // The same variables supplied by the process
        // environment alone describe — and serialize —
        // differently from the `.env` supply.
        let env_only = merge_snapshot_with_origins(
            &[OBS_USERNAME_VAR, OBS_PASSWORD_VAR],
            &vars(&[(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "pw")]),
            &vars(&[]),
        );
        let (_, env_descriptor) = env_only.stamped(
            resolve_obs_basic_with_descriptor(&lookup(&env_only.values), &reader(&empty_files()))
                .unwrap()
                .unwrap(),
        );
        assert_ne!(descriptor, env_descriptor);
        assert_ne!(
            serde_json::to_string(&descriptor).unwrap(),
            serde_json::to_string(&env_descriptor).unwrap()
        );

        // The plain resolve_* entry points resolve from the
        // caller's lookup and record that origin honestly.
        let map = vars(&[(OBS_APIKEY_VAR, "tok")]);
        let descriptor = resolve_obs_bearer_descriptor(&lookup(&map), &reader(&empty_files()))
            .unwrap()
            .unwrap();
        assert_eq!(
            descriptor.source_var_origin(),
            CredentialVarOrigin::CallerSupplied
        );
    }

    #[test]
    fn env_descriptor_stamps_process_env_origin_and_target_mirrors_url() {
        // The Env* entry points stamp snapshot origins: a
        // process-environment credential reads ProcessEnv,
        // and the typed-target forms describe the same
        // resolution as the per-URL forms.
        let _dotenv = RestoreVar::remove("GEECTL_DOTENV");
        let _user = RestoreVar::remove(OBS_USERNAME_VAR);
        let _pass = RestoreVar::remove(OBS_PASSWORD_VAR);
        let _pass_file = RestoreVar::remove(OBS_PASSWORD_FILE_VAR);
        let _key_file = RestoreVar::remove(OBS_APIKEY_FILE_VAR);
        let _ssh = RestoreVar::remove(OBS_SSH_KEY_VAR);
        let _key = RestoreVar::set(OBS_APIKEY_VAR, "env-token");
        let descriptor = EnvObsAuth::descriptor_for_url(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &[],
        )
        .unwrap();
        assert_eq!(descriptor.source_var(), OBS_APIKEY_VAR);
        assert_eq!(
            descriptor.source_var_origin(),
            CredentialVarOrigin::ProcessEnv
        );
        let target = ObsTarget::pinned("https://api.opensuse.org", "https://api.opensuse.org");
        assert_eq!(target.plain_scope_url(), "https://api.opensuse.org");
        assert_eq!(
            EnvObsAuth::descriptor_for_target(target, &[]).unwrap(),
            descriptor
        );
        let (credentials, paired) =
            EnvObsAuth::credentials_and_descriptor_for_target(target, &[]).unwrap();
        assert!(matches!(credentials, Credentials::Bearer { .. }));
        assert_eq!(paired, descriptor);
    }

    #[test]
    fn signature_descriptor_describes_key_kind_and_agent_dependency() {
        // Private-key file: signs alone, no agent variable
        // in the passthrough set, no companion.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, "/run/secrets/obs-key"),
        ]);
        let key = files(&[(
            "/run/secrets/obs-key",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----",
        )]);
        let descriptor = obs_descriptor(&map, &empty_files(), &key).unwrap();
        assert_eq!(descriptor.key_kind(), Some(SshKeyKind::PrivateKeyFile));
        assert_eq!(descriptor.agent_socket_var(), None);
        assert_eq!(descriptor.companion_private_key_path(), None);
        assert_eq!(
            descriptor.source_vars(),
            vec![OBS_USERNAME_VAR, OBS_SSH_KEY_VAR]
        );

        // Public-key file: the private half is in the agent
        // or beside it — the descriptor names the kind, the
        // agent socket variable in the passthrough set, and
        // the companion private path.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, "/run/secrets/obs-key.pub"),
        ]);
        let key = files(&[(
            "/run/secrets/obs-key.pub",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@example",
        )]);
        let descriptor = obs_descriptor(&map, &empty_files(), &key).unwrap();
        assert_eq!(descriptor.key_kind(), Some(SshKeyKind::PublicKeyFile));
        assert_eq!(descriptor.agent_socket_var(), Some(SSH_AGENT_SOCKET_VAR));
        assert_eq!(
            descriptor.companion_private_key_path().as_deref(),
            Some(absolute("/run/secrets/obs-key").as_path())
        );
        assert_eq!(
            descriptor.source_vars(),
            vec![OBS_USERNAME_VAR, OBS_SSH_KEY_VAR, SSH_AGENT_SOCKET_VAR]
        );
        let passthrough = descriptor.passthrough_vars();
        assert_eq!(passthrough[2].name(), SSH_AGENT_SOCKET_VAR);
        assert_eq!(passthrough[2].origin(), CredentialVarOrigin::ProcessEnv);
        assert_eq!(descriptor.key_fingerprint(), None);

        // A certificate public-key file's companion is the
        // private key it certifies, not the `-cert` stem.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, "/run/secrets/obs-key-cert.pub"),
        ]);
        let key = files(&[(
            "/run/secrets/obs-key-cert.pub",
            "ssh-ed25519-cert-v01@openssh.com AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@example",
        )]);
        let descriptor = obs_descriptor(&map, &empty_files(), &key).unwrap();
        assert_eq!(descriptor.key_kind(), Some(SshKeyKind::PublicKeyFile));
        assert_eq!(
            descriptor.companion_private_key_path().as_deref(),
            Some(absolute("/run/secrets/obs-key").as_path())
        );

        // Agent fingerprint: no file, the fingerprint and
        // the agent dependency described.
        let map = vars(&[
            (OBS_USERNAME_VAR, "alice"),
            (OBS_SSH_KEY_VAR, TEST_FINGERPRINT),
        ]);
        let descriptor = obs_descriptor(&map, &empty_files(), &empty_files()).unwrap();
        assert_eq!(descriptor.key_kind(), Some(SshKeyKind::AgentFingerprint));
        assert_eq!(descriptor.agent_socket_var(), Some(SSH_AGENT_SOCKET_VAR));
        assert_eq!(descriptor.file_path(), None);
        assert_eq!(descriptor.key_fingerprint(), Some(TEST_FINGERPRINT));
        assert_eq!(
            descriptor.source_vars(),
            vec![OBS_USERNAME_VAR, OBS_SSH_KEY_VAR, SSH_AGENT_SOCKET_VAR]
        );

        // The Gitea SSH key is a private-key file.
        let map = vars(&[(GITEA_SSH_KEY_VAR, "/run/secrets/gitea-key")]);
        let key = files(&[(
            "/run/secrets/gitea-key",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----",
        )]);
        let descriptor =
            resolve_gitea_ssh_key_descriptor(&lookup(&map), &opener(&key, Some(0o100600)))
                .unwrap()
                .unwrap();
        assert_eq!(descriptor.key_kind(), Some(SshKeyKind::PrivateKeyFile));
        assert_eq!(descriptor.agent_socket_var(), None);
    }

    #[test]
    fn descriptor_entry_points_mirror_every_resolver() {
        // Paired plain-source forms: credential and
        // descriptor from the one resolution, `None` when
        // nothing is configured.
        let empty = vars(&[]);
        assert_eq!(
            resolve_obs_basic_with_descriptor(&lookup(&empty), &reader(&empty_files()))
                .unwrap()
                .map(|(_, d)| d),
            None
        );
        assert_eq!(
            resolve_obs_bearer_with_descriptor(&lookup(&empty), &reader(&empty_files()))
                .unwrap()
                .map(|(_, d)| d),
            None
        );
        assert_eq!(
            resolve_gitea_bearer_with_descriptor(&lookup(&empty), &reader(&empty_files()))
                .unwrap()
                .map(|(_, d)| d),
            None
        );
        assert_eq!(
            resolve_scm_token_with_descriptor(&lookup(&empty), &reader(&empty_files())).unwrap(),
            (None, None)
        );
        assert_eq!(
            resolve_gitea_ssh_key_with_descriptor(
                &lookup(&empty),
                &opener(&empty_files(), Some(0o100600))
            )
            .unwrap()
            .map(|(_, d)| d),
            None
        );

        let map = vars(&[(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "pw")]);
        let (credentials, descriptor) =
            resolve_obs_basic_with_descriptor(&lookup(&map), &reader(&empty_files()))
                .unwrap()
                .unwrap();
        assert!(matches!(credentials, Credentials::Basic { .. }));
        assert_eq!(descriptor.winning_form(), CredentialForm::ObsBasic);

        let map = vars(&[(OBS_APIKEY_VAR, "tok")]);
        let (credentials, descriptor) =
            resolve_obs_bearer_with_descriptor(&lookup(&map), &reader(&empty_files()))
                .unwrap()
                .unwrap();
        assert!(matches!(credentials, Credentials::Bearer { .. }));
        assert_eq!(descriptor.winning_form(), CredentialForm::ObsBearer);

        let map = vars(&[(GITEA_TOKEN_VAR, "tok")]);
        let (credentials, descriptor) =
            resolve_gitea_bearer_with_descriptor(&lookup(&map), &reader(&empty_files()))
                .unwrap()
                .unwrap();
        assert!(matches!(credentials, Credentials::Bearer { .. }));
        assert_eq!(descriptor.winning_form(), CredentialForm::GiteaBearer);

        let map = vars(&[(SCM_TOKEN_VAR, "tok")]);
        let (token, descriptor) =
            resolve_scm_token_with_descriptor(&lookup(&map), &reader(&empty_files())).unwrap();
        assert_eq!(token.as_ref().map(|t| t.expose()), Some("tok"));
        assert_eq!(descriptor.unwrap().winning_form(), CredentialForm::ScmToken);

        let table = instances(&[("example", "https://gitea.example.org")]);
        let key = files(&[(
            "/run/secrets/gitea-key",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n-----END OPENSSH PRIVATE KEY-----",
        )]);
        let map = vars(&[(GITEA_SSH_KEY_VAR, "/run/secrets/gitea-key")]);
        let (credentials, descriptor) =
            resolve_gitea_ssh_key_with_descriptor(&lookup(&map), &opener(&key, Some(0o100600)))
                .unwrap()
                .unwrap();
        assert!(matches!(credentials, Credentials::SshKey { .. }));
        assert_eq!(descriptor.winning_form(), CredentialForm::GiteaSshKey);
        let (credentials, descriptor) = resolve_gitea_ssh_key_for_instance_with_descriptor(
            "example",
            &table,
            &lookup(&map),
            &opener(&key, Some(0o100600)),
        )
        .unwrap()
        .unwrap();
        assert!(matches!(credentials, Credentials::SshKey { .. }));
        assert_eq!(descriptor.effective_scope(), &CredentialScope::Plain);

        // Optional paired Basic-only and Gitea instance
        // forms: `None` when nothing is configured, the
        // pair otherwise, from the one resolution.
        assert_eq!(
            resolve_obs_basic_for_url_optional_with_descriptor(
                "https://api.opensuse.org",
                "https://api.opensuse.org",
                &[],
                &lookup(&empty),
                &reader(&empty_files()),
                &opener(&empty_files(), Some(0o100600)),
            )
            .unwrap()
            .map(|(_, d)| d),
            None
        );
        let map = vars(&[(OBS_USERNAME_VAR, "alice"), (OBS_PASSWORD_VAR, "pw")]);
        let (credentials, descriptor) = resolve_obs_basic_for_url_optional_with_descriptor(
            "https://api.opensuse.org",
            "https://api.opensuse.org",
            &[],
            &lookup(&map),
            &reader(&empty_files()),
            &opener(&empty_files(), Some(0o100600)),
        )
        .unwrap()
        .unwrap();
        assert!(matches!(credentials, Credentials::Basic { .. }));
        assert_eq!(descriptor.winning_form(), CredentialForm::ObsBasic);

        assert_eq!(
            resolve_gitea_for_instance_optional_with_descriptor(
                "example",
                &table,
                &lookup(&empty),
                &reader(&empty_files()),
            )
            .unwrap()
            .map(|(_, d)| d),
            None
        );
        let map = vars(&[("GEECTL_GITEA_TOKEN_EXAMPLE", "alias-token")]);
        let (credentials, descriptor) = resolve_gitea_for_instance_optional_with_descriptor(
            "example",
            &table,
            &lookup(&map),
            &reader(&empty_files()),
        )
        .unwrap()
        .unwrap();
        assert!(matches!(credentials, Credentials::Bearer { .. }));
        assert_eq!(
            descriptor.effective_scope(),
            &CredentialScope::Alias("example".to_string())
        );
        // The optional credential and descriptor forms agree
        // with the paired form.
        assert!(matches!(
            resolve_gitea_for_instance_optional(
                "example",
                &table,
                &lookup(&map),
                &reader(&empty_files())
            )
            .unwrap(),
            Some(Credentials::Bearer { .. })
        ));
        assert_eq!(
            resolve_gitea_for_instance_optional_descriptor(
                "example",
                &table,
                &lookup(&map),
                &reader(&empty_files()),
            )
            .unwrap(),
            Some(descriptor)
        );
    }

    #[test]
    fn descriptor_serialized_spelling_is_stable_and_versioned() {
        let map = vars(&[(OBS_APIKEY_VAR, "tok")]);
        let descriptor = resolve_obs_bearer_descriptor(&lookup(&map), &reader(&empty_files()))
            .unwrap()
            .unwrap();
        assert_eq!(descriptor.version(), 1);
        assert_eq!(
            serde_json::to_string(&descriptor).unwrap(),
            r#"{"version":1,"effective_scope":"plain","winning_form":"obs-bearer","source_var":{"name":"GEECTL_OBS_APIKEY","origin":"caller-supplied"},"username_var":null,"file_path":null,"key_fingerprint":null,"key_kind":null}"#
        );
        let back: ResolvedCredential =
            serde_json::from_str(&serde_json::to_string(&descriptor).unwrap()).unwrap();
        assert_eq!(back, descriptor);
    }

    #[test]
    fn url_for_alias_matches_the_alias_as_written() {
        let table = instances(&[("example", "https://api.example.org")]);
        assert_eq!(
            url_for_alias(&table, "example").unwrap(),
            "https://api.example.org"
        );
        assert!(url_for_alias(&table, "EXAMPLE").is_err());
    }
}
