//! `plugin` — typed host operations for external plugin executables.
//!
//! A plugin is a separate executable (`geectl-<name>` on `PATH`, or an
//! explicit `--path`). It never receives geectl credentials and never
//! speaks raw OBS HTTP through the host: it sends typed operation
//! requests as JSON lines on its stdout, the host executes them
//! through the same library operations the CLI leaves use, and the
//! host returns typed results on the plugin's stdin. The full
//! protocol is `docs/plugins.md`.
//!
//! The host enforces three gates on every call:
//! - capability: the operation must be inside the grant the user
//!   passed with `--allow` (read operations by default; write
//!   operations only when granted by class or by exact name);
//! - dry-run: write operations mutate only under the global
//!   `--live`; without it the library records the plan and the
//!   result carries it;
//! - audit: every call, refusal, and error lands in the result
//!   payload's `audit` array and on the debug channel.
//!
//! The plugin process environment is built from an allowlist, never
//! inherited: no `GEECTL_*` credential variable (plain, per-instance
//! alias, or `_FILE` variant) reaches the plugin. A user may pass
//! individual non-credential variables through with `--env NAME`;
//! credential-shaped names are refused. This is least-privilege
//! hygiene for code the user chose to run, not a sandbox: a plugin
//! is local code with the user's filesystem access, and only
//! trusted plugins should run.

use crate::cli::CommandOutput;
use crate::debug::{Debug, strip_terminal_controls};
use crate::error::{ErrorKind, GeectlError};
use crate::http::{Timeout, UreqClient};
use crate::obs::{
    BuildResults, CveId, DirectoryListing, DryRun, NamedRole, ObsClient, PackageMeta, ProjectMeta,
    Request, ResultsQuery, RevisionSpec, ServiceDef, ServiceState, SrFiling, SrPayload,
};
use crate::validators::ValidatorRegistry;
use clap::Subcommand;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The plugin protocol version this host speaks. A plugin whose
/// `ready` line names another version is refused before any call.
pub const PLUGIN_PROTOCOL: u64 = 1;

/// The largest single protocol line, in bytes, in either direction.
/// A longer line is a protocol violation, not a bigger allocation.
const MAX_LINE_BYTES: usize = 1024 * 1024;

/// Default bound on typed calls in one plugin run.
const DEFAULT_MAX_CALLS: u64 = 256;

/// Default wall-clock bound on one plugin run, in seconds.
const DEFAULT_TIMEOUT_SECS: u64 = 300;

/// The `plugin` subcommands.
#[derive(Debug, Subcommand)]
pub enum PluginCommand {
    /// Run a plugin executable with typed host operations. The
    /// plugin is `geectl-<NAME>` on PATH unless `--path` names the
    /// executable. Credentials stay in the host: the plugin calls
    /// typed operations over the protocol in `docs/plugins.md`,
    /// inside the `--allow` grant (read operations by default),
    /// and write operations mutate only under the global `--live`.
    Run {
        /// The plugin name: lowercase letters, digits, and hyphens.
        /// The executable is `geectl-<NAME>` on PATH.
        name: String,
        /// The plugin executable, instead of the PATH lookup.
        #[arg(long)]
        path: Option<PathBuf>,
        /// Grant a capability: `read`, `write`, or one exact
        /// operation name (see `plugin operations`). Repeatable.
        /// Without any `--allow`, the grant is the read operations.
        #[arg(long = "allow", value_name = "CAPABILITY")]
        allow: Vec<String>,
        /// Pass one environment variable through to the plugin by
        /// name. Repeatable. Credential-shaped names are refused;
        /// the rest of the environment is an allowlist, never
        /// inherited.
        #[arg(long = "env", value_name = "NAME")]
        env: Vec<String>,
        /// Wall-clock bound on the run, in seconds.
        #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECS)]
        timeout_secs: u64,
        /// Bound on typed calls in the run.
        #[arg(long, default_value_t = DEFAULT_MAX_CALLS)]
        max_calls: u64,
        /// Arguments for the plugin, after `--`.
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// List the plugin executables on PATH (`geectl-<name>`), the
    /// first match per name.
    List,
    /// List the typed operations a plugin may call, with the
    /// capability class and parameter names of each.
    Operations,
}

/// Whether an operation reads or mutates. The capability grant is
/// expressed in these classes plus exact operation names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Capability {
    Read,
    Write,
}

impl Capability {
    fn as_str(self) -> &'static str {
        match self {
            Capability::Read => "read",
            Capability::Write => "write",
        }
    }
}

/// One typed operation in the registry: the wire name a plugin
/// calls, its capability class, a one-line summary, and the
/// parameter names its params object carries. The registry is the
/// whole surface: a name outside it is refused, and there is no
/// raw-request operation.
struct OperationSpec {
    name: &'static str,
    capability: Capability,
    summary: &'static str,
    params: &'static [&'static str],
}

const OPERATIONS: &[OperationSpec] = &[
    OperationSpec {
        name: "remote.list-projects",
        capability: Capability::Read,
        summary: "List every project on the instance",
        params: &[],
    },
    OperationSpec {
        name: "remote.list-packages",
        capability: Capability::Read,
        summary: "List the packages in a project",
        params: &["project"],
    },
    OperationSpec {
        name: "remote.list-files",
        capability: Capability::Read,
        summary: "List a package's source files",
        params: &["project", "package", "rev?", "include_deleted?"],
    },
    OperationSpec {
        name: "remote.cat",
        capability: Capability::Read,
        summary: "Read one source file as text",
        params: &["project", "package", "file", "rev?"],
    },
    OperationSpec {
        name: "remote.package-meta",
        capability: Capability::Read,
        summary: "Read a package's meta",
        params: &["project", "package"],
    },
    OperationSpec {
        name: "remote.project-meta",
        capability: Capability::Read,
        summary: "Read a project's meta",
        params: &["project"],
    },
    OperationSpec {
        name: "remote.devel-project",
        capability: Capability::Read,
        summary: "Resolve a package's devel project and package",
        params: &["project", "package"],
    },
    OperationSpec {
        name: "remote.devel-version",
        capability: Capability::Read,
        summary: "Read a package's devel version",
        params: &["package"],
    },
    OperationSpec {
        name: "remote.maintainers",
        capability: Capability::Read,
        summary: "List a package's maintainers and bugowners",
        params: &["project", "package"],
    },
    OperationSpec {
        name: "remote.search-packages",
        capability: Capability::Read,
        summary: "Search packages by name term",
        params: &["term"],
    },
    OperationSpec {
        name: "remote.search-projects",
        capability: Capability::Read,
        summary: "Search projects by name term",
        params: &["term"],
    },
    OperationSpec {
        name: "person.whois",
        capability: Capability::Read,
        summary: "Read one person's record by login",
        params: &["login"],
    },
    OperationSpec {
        name: "request.show",
        capability: Capability::Read,
        summary: "Read one submit request",
        params: &["id"],
    },
    OperationSpec {
        name: "request.log",
        capability: Capability::Read,
        summary: "Read one submit request's history",
        params: &["id"],
    },
    OperationSpec {
        name: "request.has-open-sr",
        capability: Capability::Read,
        summary: "Whether an open submit request targets a package",
        params: &["package"],
    },
    OperationSpec {
        name: "service.list",
        capability: Capability::Read,
        summary: "List a package's source services",
        params: &["project", "package"],
    },
    OperationSpec {
        name: "service.state",
        capability: Capability::Read,
        summary: "Read a package's last service run state",
        params: &["project", "package"],
    },
    OperationSpec {
        name: "build.status",
        capability: Capability::Read,
        summary: "Read one package's build status in a repository",
        params: &["project", "package", "repository", "arch"],
    },
    OperationSpec {
        name: "build.results",
        capability: Capability::Read,
        summary: "Read a project's build results matrix",
        params: &["project", "package?", "repositories?", "arches?", "code?"],
    },
    OperationSpec {
        name: "request.file",
        capability: Capability::Write,
        summary: "File a submit request",
        params: &[
            "source_project",
            "source_package",
            "target_project",
            "target_package",
            "description",
            "changes_entry?",
            "cves?",
        ],
    },
    OperationSpec {
        name: "request.accept",
        capability: Capability::Write,
        summary: "Accept a submit request",
        params: &["id", "comment?", "force?"],
    },
    OperationSpec {
        name: "request.decline",
        capability: Capability::Write,
        summary: "Decline a submit request",
        params: &["id", "comment?"],
    },
    OperationSpec {
        name: "request.revoke",
        capability: Capability::Write,
        summary: "Revoke a submit request",
        params: &["id", "comment?"],
    },
    OperationSpec {
        name: "request.comment",
        capability: Capability::Write,
        summary: "Comment on a submit request",
        params: &["id", "body", "parent_id?"],
    },
    OperationSpec {
        name: "service.trigger",
        capability: Capability::Write,
        summary: "Trigger a package's server-side services",
        params: &["project", "package", "service?"],
    },
    OperationSpec {
        name: "build.rebuild",
        capability: Capability::Write,
        summary: "Rebuild one package in a repository",
        params: &["project", "repository", "arch", "package"],
    },
    OperationSpec {
        name: "build.restart",
        capability: Capability::Write,
        summary: "Restart one package's build in a repository",
        params: &["project", "repository", "arch", "package"],
    },
    OperationSpec {
        name: "build.abort",
        capability: Capability::Write,
        summary: "Abort one package's build in a repository",
        params: &["project", "repository", "arch", "package"],
    },
];

fn operation_spec(name: &str) -> Option<&'static OperationSpec> {
    OPERATIONS.iter().find(|spec| spec.name == name)
}

/// The capability grant for one run: which operations the plugin
/// may call. Built from the `--allow` values; no values means the
/// read class only.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Grant {
    read: bool,
    write: bool,
    exact: HashSet<String>,
}

impl Grant {
    fn parse(allow: &[String]) -> Result<Grant, GeectlError> {
        if allow.is_empty() {
            return Ok(Grant {
                read: true,
                write: false,
                exact: HashSet::new(),
            });
        }
        let mut grant = Grant {
            read: false,
            write: false,
            exact: HashSet::new(),
        };
        for value in allow {
            match value.as_str() {
                "read" => grant.read = true,
                "write" => grant.write = true,
                name if operation_spec(name).is_some() => {
                    grant.exact.insert(name.to_string());
                }
                other => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "unknown capability {other:?}: pass `read`, `write`, or an operation name from `geectl plugin operations`"
                        ),
                    ));
                }
            }
        }
        Ok(grant)
    }

    fn allows(&self, spec: &OperationSpec) -> bool {
        self.exact.contains(spec.name)
            || match spec.capability {
                Capability::Read => self.read,
                Capability::Write => self.write,
            }
    }

    /// The granted operation names, in registry order: what the
    /// hello line and the payload report.
    fn granted_operations(&self) -> Vec<&'static str> {
        OPERATIONS
            .iter()
            .filter(|spec| self.allows(spec))
            .map(|spec| spec.name)
            .collect()
    }
}

/// A plugin name is the `<name>` in `geectl-<name>`: lowercase
/// letters, digits, and hyphens, starting with a letter or digit.
/// Anything else (a path separator above all) is refused, so the
/// name can never select an executable outside the PATH search.
fn validate_plugin_name(name: &str) -> Result<(), GeectlError> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if valid {
        Ok(())
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid plugin name {name:?}: lowercase letters, digits, and hyphens, not starting or ending with a hyphen"
            ),
        ))
    }
}

/// True when an environment variable name is credential-shaped:
/// any `GEECTL_*` name (the credential variables live there,
/// plain, alias, and `_FILE` forms alike), or a name carrying a
/// credential segment. Such a name never passes through to a
/// plugin, even when the user names it with `--env`.
fn credential_shaped_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("GEECTL_") || upper.contains("API_KEY") || upper.contains("APIKEY") {
        return true;
    }
    upper.split('_').any(|segment| {
        matches!(
            segment,
            "PASSWORD"
                | "PASSWD"
                | "TOKEN"
                | "SECRET"
                | "CREDENTIAL"
                | "CREDENTIALS"
                | "PRIVATE"
                | "KEY"
        )
    })
}

/// Validate one `--env` passthrough name: a plain variable name,
/// never credential-shaped.
fn validate_env_passthrough(name: &str) -> Result<(), GeectlError> {
    let valid_name = !name.is_empty()
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid_name {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid environment variable name {name:?}"),
        ));
    }
    if credential_shaped_env_name(name) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "refusing to pass {name} to a plugin: credential variables never reach plugins"
            ),
        ));
    }
    Ok(())
}

/// The environment variables a plugin inherits by default: the
/// process basics a local executable needs, and nothing else. No
/// credential variable is on the list, and the list is the whole
/// inheritance — the host environment is never passed wholesale.
const PLUGIN_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "TZ",
    // Windows process basics.
    "SystemRoot",
    "WINDIR",
    "TEMP",
    "TMP",
    "PATHEXT",
    "USERPROFILE",
];

/// Build the plugin's environment from the allowlist, the user's
/// validated passthrough names, and the host's own non-secret
/// `GEECTL_PLUGIN_*` facts. Reads go through `lookup` so tests pin
/// values without touching the process environment.
fn plugin_env(
    name: &str,
    live: bool,
    grant: &Grant,
    passthrough: &[String],
    lookup: impl Fn(&str) -> Option<OsString>,
) -> Vec<(String, OsString)> {
    let mut env: Vec<(String, OsString)> = Vec::new();
    for var in PLUGIN_ENV_ALLOWLIST {
        if let Some(value) = lookup(var) {
            env.push((var.to_string(), value));
        }
    }
    for var in passthrough {
        if let Some(value) = lookup(var) {
            env.retain(|(existing, _)| existing != var);
            env.push((var.clone(), value));
        }
    }
    env.push(("GEECTL_PLUGIN_NAME".to_string(), OsString::from(name)));
    env.push((
        "GEECTL_PLUGIN_PROTOCOL".to_string(),
        OsString::from(PLUGIN_PROTOCOL.to_string()),
    ));
    env.push((
        "GEECTL_PLUGIN_LIVE".to_string(),
        OsString::from(if live { "1" } else { "0" }),
    ));
    env.push((
        "GEECTL_PLUGIN_CAPABILITIES".to_string(),
        OsString::from(grant.granted_operations().join(",")),
    ));
    env
}

/// Typed params for one operation. Unknown fields are refused:
/// a misspelled parameter fails the call instead of being ignored.
fn parse_params<T: for<'de> Deserialize<'de>>(op: &str, params: &Value) -> Result<T, GeectlError> {
    serde_json::from_value(params.clone()).map_err(|err| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("invalid params for {op}: {err}"),
        )
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoParams {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectParams {
    project: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageParams {
    package: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectPackageParams {
    project: String,
    package: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListFilesParams {
    project: String,
    package: String,
    #[serde(default)]
    rev: Option<String>,
    #[serde(default)]
    include_deleted: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CatParams {
    project: String,
    package: String,
    file: String,
    #[serde(default)]
    rev: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TermParams {
    term: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginParams {
    login: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestIdParams {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildStatusParams {
    project: String,
    package: String,
    repository: String,
    arch: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildResultsParams {
    project: String,
    #[serde(default)]
    package: Option<String>,
    #[serde(default)]
    repositories: Vec<String>,
    #[serde(default)]
    arches: Vec<String>,
    #[serde(default)]
    code: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRequestParams {
    source_project: String,
    source_package: String,
    target_project: String,
    target_package: String,
    description: String,
    #[serde(default)]
    changes_entry: String,
    #[serde(default)]
    cves: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptParams {
    id: String,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestCommentParams {
    id: String,
    #[serde(default)]
    comment: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddCommentParams {
    id: String,
    body: String,
    #[serde(default)]
    parent_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TriggerServiceParams {
    project: String,
    package: String,
    #[serde(default)]
    service: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildActionParams {
    project: String,
    repository: String,
    arch: String,
    package: String,
}

fn named_role_json(role: &NamedRole) -> Value {
    json!({
        "name": role.name,
        "role": role.role,
        "email": role.email,
        "realname": role.realname,
    })
}

fn package_meta_json(meta: &PackageMeta) -> Value {
    json!({
        "name": meta.name,
        "project": meta.project,
        "title": meta.title,
        "description": meta.description,
        "url": meta.url,
        "scmsync": meta.scmsync,
        "releasename": meta.releasename,
        "devel": meta.devel.as_ref().map(|(project, package)| {
            json!({"project": project, "package": package})
        }),
        "persons": meta.persons.iter().map(named_role_json).collect::<Vec<_>>(),
        "groups": meta.groups.iter().map(named_role_json).collect::<Vec<_>>(),
        "build": meta.build.iter().map(|flag| {
            json!({
                "enabled": flag.enabled,
                "repository": flag.repository,
                "arch": flag.arch,
            })
        }).collect::<Vec<_>>(),
    })
}

fn project_meta_json(meta: &ProjectMeta) -> Value {
    json!({
        "name": meta.name,
        "kind": meta.kind,
        "title": meta.title,
        "description": meta.description,
        "url": meta.url,
        "scmsync": meta.scmsync,
        "devel": meta.devel,
        "persons": meta.persons.iter().map(named_role_json).collect::<Vec<_>>(),
        "groups": meta.groups.iter().map(named_role_json).collect::<Vec<_>>(),
        "repositories": meta.repositories.iter().map(|repo| {
            json!({
                "name": repo.name,
                "arch": repo.arch,
                "paths": repo.paths.iter().map(|(project, repository)| {
                    json!({"project": project, "repository": repository})
                }).collect::<Vec<_>>(),
                "rebuild": repo.rebuild,
                "block": repo.block,
                "linkedbuild": repo.linkedbuild,
            })
        }).collect::<Vec<_>>(),
        "maintenance": meta.maintenance,
    })
}

fn service_state_json(state: &ServiceState) -> Value {
    json!({
        "code": state.code.to_string(),
        "xsrcmd5": state.xsrcmd5,
        "lsrcmd5": state.lsrcmd5,
        "error": state.error,
    })
}

fn service_def_json(service: &ServiceDef) -> Value {
    json!({
        "name": service.name,
        "mode": service.mode,
        "params": service.params.iter().map(|param| {
            json!({"name": param.name, "value": param.value})
        }).collect::<Vec<_>>(),
        "comments": service.comments,
    })
}

fn directory_listing_json(listing: &DirectoryListing) -> Value {
    json!({
        "entries": listing.entries.iter().map(|entry| {
            json!({
                "name": entry.name,
                "size": entry.size,
                "mtime": entry.mtime,
                "md5": entry.md5,
            })
        }).collect::<Vec<_>>(),
        "linkinfo": listing.linkinfo.as_ref().map(|(project, package)| {
            json!({"project": project, "package": package})
        }),
        "link_error": listing.link_error,
        "serviceinfo": listing.serviceinfo.as_ref().map(service_state_json),
        "srcmd5": listing.srcmd5,
    })
}

fn request_json(request: &Request) -> Value {
    json!({
        "id": request.id,
        "creator": request.creator,
        "title": request.title,
        "description": request.description,
        "actions": request.actions.iter().map(|action| {
            json!({"type": action.type_name()})
        }).collect::<Vec<_>>(),
        "state": {
            "name": request.state.name.as_str(),
            "who": request.state.who,
            "when": request.state.when,
            "created": request.state.created,
            "superseded_by": request.state.superseded_by,
            "approver": request.state.approver,
            "comment": request.state.comment,
        },
        "reviews": request.reviews.iter().map(|review| {
            json!({
                "state": review.state.as_str(),
                "when": review.when,
                "who": review.who,
                "by_user": review.by_user,
                "by_group": review.by_group,
                "by_project": review.by_project,
                "by_package": review.by_package,
                "comment": review.comment,
            })
        }).collect::<Vec<_>>(),
        "history": request.history.iter().map(|entry| {
            json!({
                "who": entry.who,
                "when": entry.when,
                "description": entry.description,
                "comment": entry.comment,
            })
        }).collect::<Vec<_>>(),
        "accept_at": request.accept_at,
    })
}

fn build_results_json(results: &BuildResults) -> Value {
    json!({
        "state": results.state,
        "results": results.results.iter().map(|result| {
            json!({
                "project": result.project,
                "repository": result.repository,
                "arch": result.arch,
                "code": result.code,
                "state": result.state,
                "dirty": result.dirty,
                "details": result.details,
                "statuses": result.statuses.iter().map(|status| {
                    json!({
                        "package": status.package,
                        "code": status.code,
                        "details": status.details,
                    })
                }).collect::<Vec<_>>(),
            })
        }).collect::<Vec<_>>(),
    })
}

/// The host side of the protocol: executes one typed operation.
/// The production host is the OBS client; tests use a fake, so the
/// protocol, grant, and audit logic are exercised without HTTP.
trait OperationHost {
    fn call(&mut self, op: &str, params: &Value, dry_run: &DryRun) -> Result<Value, GeectlError>;
}

/// The production host: typed operations over the authenticated
/// OBS client the CLI leaves build. Credentials live here, in the
/// host process, and never cross to the plugin.
struct ObsHost<'a> {
    client: &'a ObsClient<'a>,
    debug: Debug,
}

impl OperationHost for ObsHost<'_> {
    fn call(&mut self, op: &str, params: &Value, dry_run: &DryRun) -> Result<Value, GeectlError> {
        let client = self.client;
        match op {
            "remote.list-projects" => {
                let _: NoParams = parse_params(op, params)?;
                Ok(json!({"projects": client.list_projects()?}))
            }
            "remote.list-packages" => {
                let p: ProjectParams = parse_params(op, params)?;
                Ok(json!({
                    "project": p.project,
                    "packages": client.list_packages(&p.project)?,
                }))
            }
            "remote.list-files" => {
                let p: ListFilesParams = parse_params(op, params)?;
                let rev = p.rev.as_deref().map(RevisionSpec::parse).transpose()?;
                let listing =
                    client.list_files(&p.project, &p.package, rev.as_ref(), p.include_deleted)?;
                Ok(json!({
                    "project": p.project,
                    "package": p.package,
                    "listing": directory_listing_json(&listing),
                }))
            }
            "remote.cat" => {
                let p: CatParams = parse_params(op, params)?;
                let rev = p.rev.as_deref().map(RevisionSpec::parse).transpose()?;
                Ok(json!({
                    "project": p.project,
                    "package": p.package,
                    "file": p.file,
                    "content": client.cat(&p.project, &p.package, &p.file, rev)?,
                }))
            }
            "remote.package-meta" => {
                let p: ProjectPackageParams = parse_params(op, params)?;
                let (_raw, meta) = client.read_package_meta(&p.project, &p.package)?;
                Ok(json!({"meta": package_meta_json(&meta)}))
            }
            "remote.project-meta" => {
                let p: ProjectParams = parse_params(op, params)?;
                let (_raw, meta) = client.read_project_meta(&p.project)?;
                Ok(json!({"meta": project_meta_json(&meta)}))
            }
            "remote.devel-project" => {
                let p: ProjectPackageParams = parse_params(op, params)?;
                let devel = client.devel_project(&p.project, &p.package)?;
                Ok(json!({
                    "project": p.project,
                    "package": p.package,
                    "devel": devel.map(|record| json!({
                        "project": record.project,
                        "package": record.package,
                        "source": record.source.as_str(),
                    })),
                }))
            }
            "remote.devel-version" => {
                let p: PackageParams = parse_params(op, params)?;
                Ok(json!({
                    "package": p.package,
                    "version": client.devel_version(&p.package)?,
                }))
            }
            "remote.maintainers" => {
                let p: ProjectPackageParams = parse_params(op, params)?;
                let roles = client.maintainers(&p.project, &p.package)?;
                Ok(json!({
                    "project": p.project,
                    "package": p.package,
                    "maintainers": roles.iter().map(named_role_json).collect::<Vec<_>>(),
                }))
            }
            "remote.search-packages" => {
                let p: TermParams = parse_params(op, params)?;
                let matches = client.search_packages(&p.term)?;
                Ok(json!({
                    "term": p.term,
                    "matches": matches.iter().map(|m| json!({
                        "name": m.name,
                        "project": m.project,
                        "title": m.title,
                        "description": m.description,
                    })).collect::<Vec<_>>(),
                }))
            }
            "remote.search-projects" => {
                let p: TermParams = parse_params(op, params)?;
                let matches = client.search_projects(&p.term)?;
                Ok(json!({
                    "term": p.term,
                    "matches": matches.iter().map(|m| json!({
                        "name": m.name,
                        "title": m.title,
                        "description": m.description,
                    })).collect::<Vec<_>>(),
                }))
            }
            "person.whois" => {
                let p: LoginParams = parse_params(op, params)?;
                let person = client.whois(&p.login)?;
                Ok(json!({
                    "login": person.login,
                    "email": person.email,
                    "realname": person.realname,
                    "state": person.state,
                }))
            }
            "request.show" => {
                let p: RequestIdParams = parse_params(op, params)?;
                Ok(json!({"request": request_json(&client.show_request(&p.id)?)}))
            }
            "request.log" => {
                let p: RequestIdParams = parse_params(op, params)?;
                let history = client.request_log(&p.id)?;
                Ok(json!({
                    "id": p.id,
                    "history": history.iter().map(|entry| json!({
                        "who": entry.who,
                        "when": entry.when,
                        "description": entry.description,
                        "comment": entry.comment,
                    })).collect::<Vec<_>>(),
                }))
            }
            "request.has-open-sr" => {
                let p: PackageParams = parse_params(op, params)?;
                Ok(json!({
                    "package": p.package,
                    "has_open_sr": client.has_open_sr(&p.package)?,
                }))
            }
            "service.list" => {
                let p: ProjectPackageParams = parse_params(op, params)?;
                let services = client.list_services(&p.project, &p.package)?;
                Ok(json!({
                    "project": p.project,
                    "package": p.package,
                    "services": services.as_ref().map(|services| {
                        services.iter().map(service_def_json).collect::<Vec<_>>()
                    }),
                }))
            }
            "service.state" => {
                let p: ProjectPackageParams = parse_params(op, params)?;
                let state = client.service_state(&p.project, &p.package)?;
                Ok(json!({
                    "project": p.project,
                    "package": p.package,
                    "state": state.as_ref().map(service_state_json),
                }))
            }
            "build.status" => {
                let p: BuildStatusParams = parse_params(op, params)?;
                let status = client.build_status(&p.project, &p.package, &p.repository, &p.arch)?;
                Ok(json!({
                    "project": p.project,
                    "package": p.package,
                    "repository": p.repository,
                    "arch": p.arch,
                    "status": status,
                }))
            }
            "build.results" => {
                let p: BuildResultsParams = parse_params(op, params)?;
                let query = ResultsQuery {
                    package: p.package,
                    repositories: p.repositories,
                    arches: p.arches,
                    code: p.code,
                    ..ResultsQuery::default()
                };
                let results = client.results(&p.project, &query)?;
                Ok(json!({
                    "project": p.project,
                    "results": build_results_json(&results),
                }))
            }
            "request.file" => {
                let p: FileRequestParams = parse_params(op, params)?;
                let cves = p
                    .cves
                    .iter()
                    .map(|cve| CveId::parse(cve))
                    .collect::<Result<Vec<_>, _>>()?;
                let payload = SrPayload::new(
                    &p.source_project,
                    &p.source_package,
                    &p.target_project,
                    &p.target_package,
                    &p.description,
                    &p.changes_entry,
                    &cves,
                )?;
                let filing = SrFiling::new(client, dry_run, ValidatorRegistry::new())
                    .with_debug(self.debug.clone());
                let filed = filing.file(&payload)?;
                Ok(json!({
                    "filed": filed.as_ref().map(|filed| json!({
                        "id": filed.id,
                        "superseded": filed.superseded,
                        "freshness": filed.freshness.as_str(),
                    })),
                    "dry_run": dry_run.enabled(),
                }))
            }
            "request.accept" => {
                let p: AcceptParams = parse_params(op, params)?;
                client.accept_request(&p.id, &p.comment, p.force, dry_run)?;
                Ok(
                    json!({"id": p.id, "accepted": !dry_run.enabled(), "dry_run": dry_run.enabled()}),
                )
            }
            "request.decline" => {
                let p: RequestCommentParams = parse_params(op, params)?;
                client.decline_request(&p.id, &p.comment, dry_run)?;
                Ok(
                    json!({"id": p.id, "declined": !dry_run.enabled(), "dry_run": dry_run.enabled()}),
                )
            }
            "request.revoke" => {
                let p: RequestCommentParams = parse_params(op, params)?;
                client.revoke_request(&p.id, &p.comment, dry_run)?;
                Ok(json!({"id": p.id, "revoked": !dry_run.enabled(), "dry_run": dry_run.enabled()}))
            }
            "request.comment" => {
                let p: AddCommentParams = parse_params(op, params)?;
                client.add_comment(&p.id, &p.body, p.parent_id.as_deref(), dry_run)?;
                Ok(
                    json!({"id": p.id, "commented": !dry_run.enabled(), "dry_run": dry_run.enabled()}),
                )
            }
            "service.trigger" => {
                let p: TriggerServiceParams = parse_params(op, params)?;
                let triggered = client.trigger_service(
                    &p.project,
                    &p.package,
                    p.service.as_deref(),
                    dry_run,
                )?;
                Ok(json!({
                    "project": p.project,
                    "package": p.package,
                    "service": p.service,
                    "triggered": triggered.is_some(),
                    "code": triggered.as_ref().map(|t| t.code.as_str()),
                    "scmsync": triggered.as_ref().map(|t| t.scmsync),
                    "skipped": triggered.as_ref().map(|t| {
                        t.skipped.iter().map(|skipped| json!({
                            "name": skipped.name,
                            "mode": skipped.mode,
                        })).collect::<Vec<_>>()
                    }),
                    "dry_run": dry_run.enabled(),
                }))
            }
            "build.rebuild" | "build.restart" | "build.abort" => {
                let p: BuildActionParams = parse_params(op, params)?;
                match op {
                    "build.rebuild" => {
                        client.rebuild_package(
                            &p.project,
                            &p.repository,
                            &p.arch,
                            &p.package,
                            dry_run,
                        )?;
                    }
                    "build.restart" => {
                        client.restart_build(
                            &p.project,
                            &p.repository,
                            &p.arch,
                            &p.package,
                            dry_run,
                        )?;
                    }
                    _ => {
                        client.abort_build(
                            &p.project,
                            &p.repository,
                            &p.arch,
                            &p.package,
                            dry_run,
                        )?;
                    }
                }
                Ok(json!({
                    "project": p.project,
                    "repository": p.repository,
                    "arch": p.arch,
                    "package": p.package,
                    "dry_run": dry_run.enabled(),
                }))
            }
            other => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("unknown operation {other:?}: see `geectl plugin operations`"),
            )),
        }
    }
}

/// The executable file name for a plugin name on this platform.
fn plugin_file_name(name: &str) -> String {
    if cfg!(windows) {
        format!("geectl-{name}.exe")
    } else {
        format!("geectl-{name}")
    }
}

/// True when `path` is a regular file the process may execute.
/// On Unix the executable bit decides; elsewhere existence does.
fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// The PATH directories, in search order. An empty entry means the
/// current directory, as the shell reads it.
fn path_dirs(path_var: Option<OsString>) -> Vec<PathBuf> {
    let Some(path_var) = path_var else {
        return Vec::new();
    };
    std::env::split_paths(&path_var).collect()
}

/// Resolve a plugin name to its executable on PATH: the first
/// `geectl-<name>` that is an executable file.
fn resolve_plugin(name: &str, dirs: &[PathBuf]) -> Option<PathBuf> {
    let file_name = plugin_file_name(name);
    dirs.iter()
        .map(|dir| dir.join(&file_name))
        .find(|candidate| is_executable_file(candidate))
}

/// Every plugin on PATH: name and executable, first match per
/// name, sorted by name. Files that are not executable, and names
/// the run leaf would refuse, are not plugins.
fn discover_plugins(dirs: &[PathBuf]) -> Vec<(String, PathBuf)> {
    let mut found: Vec<(String, PathBuf)> = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Some(file_name) = file_name.to_str() else {
                continue;
            };
            let Some(rest) = file_name.strip_prefix("geectl-") else {
                continue;
            };
            let name = rest.strip_suffix(".exe").unwrap_or(rest);
            if validate_plugin_name(name).is_err() {
                continue;
            }
            if found.iter().any(|(existing, _)| existing == name) {
                continue;
            }
            let path = entry.path();
            if is_executable_file(&path) {
                found.push((name.to_string(), path));
            }
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

/// One audit record per call the plugin attempted, granted or not.
fn audit_entry(
    seq: u64,
    op: &str,
    capability: Option<Capability>,
    outcome: &str,
    dry_run: bool,
) -> Value {
    json!({
        "seq": seq,
        "op": op,
        "capability": capability.map(Capability::as_str),
        "outcome": outcome,
        "dry_run": dry_run,
    })
}

/// The settings of one plugin run, resolved before spawn.
struct RunSettings {
    name: String,
    executable: PathBuf,
    grant: Grant,
    env: Vec<(String, OsString)>,
    args: Vec<String>,
    live: bool,
    timeout: Duration,
    max_calls: u64,
}

/// Read bounded protocol lines from the plugin's stdout on a
/// thread, so the host loop can enforce the run deadline while a
/// call is outstanding. Each item is one line without its newline;
/// `Err` is a protocol violation (oversized or non-UTF-8 line).
fn spawn_line_reader(stdout: std::process::ChildStdout) -> mpsc::Receiver<Result<String, String>> {
    let (sender, receiver) = mpsc::channel();
    crate::env::spawn_thread(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut buf = Vec::new();
            let read = reader
                .by_ref()
                .take((MAX_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut buf);
            match read {
                Ok(0) => break,
                Ok(_) => {
                    if buf.len() > MAX_LINE_BYTES && !buf.ends_with(b"\n") {
                        let _ = sender
                            .send(Err(format!("protocol line exceeds {MAX_LINE_BYTES} bytes")));
                        break;
                    }
                    while matches!(buf.last(), Some(b'\n' | b'\r')) {
                        buf.pop();
                    }
                    if buf.is_empty() {
                        continue;
                    }
                    match String::from_utf8(buf) {
                        Ok(line) => {
                            if sender.send(Ok(line)).is_err() {
                                break;
                            }
                        }
                        Err(_) => {
                            let _ = sender.send(Err("protocol line is not UTF-8".to_string()));
                            break;
                        }
                    }
                }
                Err(err) => {
                    let _ = sender.send(Err(format!("reading plugin output: {err}")));
                    break;
                }
            }
        }
    });
    receiver
}

/// Forward the plugin's stderr to the host's stderr, prefixed and
/// stripped of terminal controls, so plugin diagnostics can never
/// impersonate host output. Lines are capped; the rest of an
/// overlong line is dropped, never buffered whole.
fn spawn_stderr_forwarder(stderr: std::process::ChildStderr, name: String) {
    crate::env::spawn_thread(move || {
        let mut reader = BufReader::new(stderr);
        loop {
            let mut buf = Vec::new();
            let read = reader.by_ref().take(8192).read_until(b'\n', &mut buf);
            match read {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    while matches!(buf.last(), Some(b'\n' | b'\r')) {
                        buf.pop();
                    }
                    let line = String::from_utf8_lossy(&buf);
                    eprintln!("plugin {name}: {}", strip_terminal_controls(&line));
                }
            }
        }
    });
}

fn write_line(writer: &mut impl Write, value: &Value) -> Result<(), GeectlError> {
    let line = value.to_string();
    if line.len() > MAX_LINE_BYTES {
        return Err(GeectlError::new(
            ErrorKind::ContentTooLarge,
            format!(
                "host protocol line of {} bytes exceeds the {MAX_LINE_BYTES} byte bound",
                line.len()
            ),
        ));
    }
    writer
        .write_all(line.as_bytes())
        .and_then(|()| writer.write_all(b"\n"))
        .and_then(|()| writer.flush())
        .map_err(|err| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("writing to the plugin: {err}"),
            )
        })
}

fn protocol_error(name: &str, detail: impl std::fmt::Display) -> GeectlError {
    GeectlError::new(
        ErrorKind::InvalidInput,
        format!("plugin {name} protocol violation: {detail}"),
    )
}

/// Wait for the child to exit before `deadline`; kill it when the
/// deadline passes. Returns the exit code (`None` when the process
/// died by signal or had to be killed) and whether it was killed.
fn wait_for_child(child: &mut Child, deadline: Instant) -> (Option<i32>, bool) {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return (status.code(), false),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return (None, true);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return (None, false),
        }
    }
}

/// Run one plugin against `host`: spawn, handshake, serve typed
/// calls inside the grant, collect the audit, and return the
/// payload with its outcome code. A plugin that exits non-zero
/// still returns its payload (audit included) with exit code 1; a
/// protocol violation, a timeout, or a spawn failure is an error.
fn run_plugin_with_host(
    settings: &RunSettings,
    host: &mut dyn OperationHost,
    debug: &Debug,
) -> Result<CommandOutput, GeectlError> {
    let mut command = crate::env::command(&settings.executable);
    command
        .args(&settings.args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (var, value) in &settings.env {
        command.env(var, value);
    }
    let mut child = command.spawn().map_err(|err| {
        GeectlError::new(
            ErrorKind::InternalError,
            format!(
                "cannot run plugin {} ({}): {err}",
                settings.name,
                settings.executable.display()
            ),
        )
    })?;
    let deadline = Instant::now() + settings.timeout;
    let mut stdin = BufWriter::new(child.stdin.take().expect("stdin piped"));
    let lines = spawn_line_reader(child.stdout.take().expect("stdout piped"));
    spawn_stderr_forwarder(
        child.stderr.take().expect("stderr piped"),
        settings.name.clone(),
    );

    let outcome = serve_plugin(settings, host, debug, &mut stdin, &lines, deadline);
    // Closing stdin is the plugin's EOF signal; the child then has
    // until the deadline to exit on its own. A failed serve kills
    // the child at once: a plugin that violated the protocol or
    // overran the bound does not get the remaining time.
    drop(stdin);
    if outcome.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let (exit_code, killed) = wait_for_child(&mut child, deadline);
    let (result, audit) = outcome?;
    if killed {
        return Err(GeectlError::new(
            ErrorKind::Timeout,
            format!(
                "plugin {} did not exit within {} seconds and was killed",
                settings.name,
                settings.timeout.as_secs()
            ),
        ));
    }
    let payload = json!({
        "plugin": settings.name,
        "executable": settings.executable.display().to_string(),
        "protocol": PLUGIN_PROTOCOL,
        "live": settings.live,
        "capabilities": settings.grant.granted_operations(),
        "calls": audit.len(),
        "audit": audit,
        "result": result,
        "exit_code": exit_code,
    });
    let text = format!(
        "plugin {}: {} call(s), exit {}",
        settings.name,
        payload["calls"],
        exit_code.map_or_else(|| "signal".to_string(), |code| code.to_string())
    );
    Ok(CommandOutput {
        payload,
        text,
        exit_code: if exit_code == Some(0) { 0 } else { 1 },
    })
}

/// The protocol loop: hello, ready, then calls until `done` or
/// EOF. Returns the plugin's result value and the audit records.
fn serve_plugin(
    settings: &RunSettings,
    host: &mut dyn OperationHost,
    debug: &Debug,
    stdin: &mut impl Write,
    lines: &mpsc::Receiver<Result<String, String>>,
    deadline: Instant,
) -> Result<(Value, Vec<Value>), GeectlError> {
    write_line(
        stdin,
        &json!({
            "type": "hello",
            "protocol": PLUGIN_PROTOCOL,
            "plugin": settings.name,
            "live": settings.live,
            "capabilities": settings.grant.granted_operations(),
            "args": settings.args,
        }),
    )?;

    let next_line = |lines: &mpsc::Receiver<Result<String, String>>| {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match lines.recv_timeout(remaining) {
            Ok(Ok(line)) => Ok(Some(line)),
            Ok(Err(detail)) => Err(protocol_error(&settings.name, detail)),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(GeectlError::new(
                ErrorKind::Timeout,
                format!(
                    "plugin {} exceeded the {} second bound",
                    settings.name,
                    settings.timeout.as_secs()
                ),
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => Ok(None),
        }
    };

    // Handshake: the first line is `ready`, naming the protocol
    // version and, optionally, the operations the plugin intends
    // to call. An intended operation outside the grant refuses the
    // run before any call executes.
    let Some(first) = next_line(lines)? else {
        return Err(protocol_error(
            &settings.name,
            "closed its output before the ready line",
        ));
    };
    let ready: Value = serde_json::from_str(&first)
        .map_err(|err| protocol_error(&settings.name, format!("ready line is not JSON: {err}")))?;
    if ready["type"] != "ready" {
        return Err(protocol_error(
            &settings.name,
            "first line is not a ready line",
        ));
    }
    if ready["protocol"].as_u64() != Some(PLUGIN_PROTOCOL) {
        return Err(protocol_error(
            &settings.name,
            format!(
                "ready line names protocol {}, the host speaks {PLUGIN_PROTOCOL}",
                ready["protocol"]
            ),
        ));
    }
    if let Some(intended) = ready.get("capabilities") {
        let Some(intended) = intended.as_array() else {
            return Err(protocol_error(
                &settings.name,
                "ready capabilities is not an array",
            ));
        };
        for entry in intended {
            let Some(op) = entry.as_str() else {
                return Err(protocol_error(
                    &settings.name,
                    "ready capabilities entries are operation names",
                ));
            };
            match operation_spec(op) {
                Some(spec) if settings.grant.allows(spec) => {}
                Some(_) => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "plugin {} asks for {op}, which the grant does not cover; pass --allow {op} or --allow {} to grant it",
                            settings.name,
                            operation_spec(op).expect("checked").capability.as_str()
                        ),
                    ));
                }
                None => {
                    return Err(protocol_error(
                        &settings.name,
                        format!("ready line names unknown operation {op:?}"),
                    ));
                }
            }
        }
    }

    let dry_run = DryRun::new(!settings.live).with_debug(debug.clone());
    let mut audit: Vec<Value> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut result = Value::Null;
    while let Some(line) = next_line(lines)? {
        let message: Value = serde_json::from_str(&line)
            .map_err(|err| protocol_error(&settings.name, format!("line is not JSON: {err}")))?;
        match message["type"].as_str() {
            Some("done") => {
                result = message.get("result").cloned().unwrap_or(Value::Null);
                break;
            }
            Some("call") => {
                let seq = audit.len() as u64 + 1;
                let id = message.get("id").cloned().unwrap_or(Value::Null);
                let Some(op) = message["op"].as_str() else {
                    return Err(protocol_error(
                        &settings.name,
                        "call line carries no operation name",
                    ));
                };
                let op = op.to_string();
                let params = message.get("params").cloned().unwrap_or_else(|| json!({}));
                let spec = operation_spec(&op);
                let refuse = |audit: &mut Vec<Value>, err: GeectlError| {
                    audit.push(audit_entry(
                        seq,
                        &op,
                        spec.map(|spec| spec.capability),
                        "refused",
                        false,
                    ));
                    debug.emit(&format!(
                        "plugin {} call {seq} {op} refused: {}",
                        settings.name, err.context
                    ));
                    json!({
                        "type": "result",
                        "id": id,
                        "ok": false,
                        "error": err.to_json(),
                    })
                };
                let reply = if id.is_null() || !(id.is_string() || id.is_number()) {
                    refuse(
                        &mut audit,
                        GeectlError::new(
                            ErrorKind::InvalidInput,
                            "call id must be a string or a number",
                        ),
                    )
                } else if !seen_ids.insert(id.to_string()) {
                    refuse(
                        &mut audit,
                        GeectlError::new(
                            ErrorKind::InvalidInput,
                            format!("duplicate call id {id}"),
                        ),
                    )
                } else if seq > settings.max_calls {
                    refuse(
                        &mut audit,
                        GeectlError::new(
                            ErrorKind::InvalidInput,
                            format!("call bound of {} reached for this run", settings.max_calls),
                        ),
                    )
                } else if spec.is_none() {
                    refuse(
                        &mut audit,
                        GeectlError::new(
                            ErrorKind::InvalidInput,
                            format!("unknown operation {op:?}: see `geectl plugin operations`"),
                        ),
                    )
                } else if !settings.grant.allows(spec.expect("checked")) {
                    refuse(
                        &mut audit,
                        GeectlError::new(
                            ErrorKind::InvalidInput,
                            format!(
                                "operation {op} is outside the grant for plugin {}; pass --allow {op} or --allow {}",
                                settings.name,
                                spec.expect("checked").capability.as_str()
                            ),
                        ),
                    )
                } else {
                    let spec = spec.expect("checked");
                    let plan_before = dry_run.plan().len();
                    match host.call(&op, &params, &dry_run) {
                        Ok(value) => {
                            let plan: Vec<String> =
                                dry_run.plan().into_iter().skip(plan_before).collect();
                            audit.push(audit_entry(
                                seq,
                                &op,
                                Some(spec.capability),
                                "ok",
                                dry_run.enabled() && spec.capability == Capability::Write,
                            ));
                            debug.emit(&format!("plugin {} call {seq} {op} ok", settings.name));
                            json!({
                                "type": "result",
                                "id": id,
                                "ok": true,
                                "result": value,
                                "dry_run": dry_run.enabled()
                                    && spec.capability == Capability::Write,
                                "plan": plan,
                            })
                        }
                        Err(err) => {
                            audit.push(audit_entry(
                                seq,
                                &op,
                                Some(spec.capability),
                                "error",
                                dry_run.enabled() && spec.capability == Capability::Write,
                            ));
                            debug.emit(&format!(
                                "plugin {} call {seq} {op} error: {}",
                                settings.name, err.context
                            ));
                            json!({
                                "type": "result",
                                "id": id,
                                "ok": false,
                                "error": err.to_json(),
                            })
                        }
                    }
                };
                write_line(stdin, &reply)?;
            }
            _ => {
                return Err(protocol_error(
                    &settings.name,
                    format!("unknown message type {}", message["type"]),
                ));
            }
        }
    }
    Ok((result, audit))
}

/// Run a `plugin` command.
pub fn run_plugin(
    command: PluginCommand,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
    match command {
        PluginCommand::List => {
            let plugins = discover_plugins(&path_dirs(crate::env::var_os("PATH")));
            let payload = json!({
                "plugins": plugins.iter().map(|(name, path)| json!({
                    "name": name,
                    "path": path.display().to_string(),
                })).collect::<Vec<_>>(),
            });
            let text = if plugins.is_empty() {
                "no plugins on PATH".to_string()
            } else {
                plugins
                    .iter()
                    .map(|(name, path)| format!("{name}\t{}", path.display()))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            Ok(CommandOutput::from((payload, text)))
        }
        PluginCommand::Operations => {
            let payload = json!({
                "protocol": PLUGIN_PROTOCOL,
                "operations": OPERATIONS.iter().map(|spec| json!({
                    "name": spec.name,
                    "capability": spec.capability.as_str(),
                    "summary": spec.summary,
                    "params": spec.params,
                })).collect::<Vec<_>>(),
            });
            let text = OPERATIONS
                .iter()
                .map(|spec| {
                    format!(
                        "{}\t{}\t{}",
                        spec.name,
                        spec.capability.as_str(),
                        spec.summary
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            Ok(CommandOutput::from((payload, text)))
        }
        PluginCommand::Run {
            name,
            path,
            allow,
            env,
            timeout_secs,
            max_calls,
            args,
        } => {
            validate_plugin_name(&name)?;
            let grant = Grant::parse(&allow)?;
            for var in &env {
                validate_env_passthrough(var)?;
                if crate::env::var_os(var).is_none() {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("--env {var} is not set in the host environment"),
                    ));
                }
            }
            if timeout_secs == 0 {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "--timeout-secs must be at least 1",
                ));
            }
            if max_calls == 0 {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "--max-calls must be at least 1",
                ));
            }
            let executable = match path {
                Some(path) => {
                    if !is_executable_file(&path) {
                        return Err(GeectlError::new(
                            ErrorKind::NotFound,
                            format!(
                                "plugin executable {} is not an executable file",
                                path.display()
                            ),
                        ));
                    }
                    path
                }
                None => resolve_plugin(&name, &path_dirs(crate::env::var_os("PATH"))).ok_or_else(
                    || {
                        GeectlError::new(
                            ErrorKind::NotFound,
                            format!(
                                "no plugin {name:?} on PATH: expected an executable named {}",
                                plugin_file_name(&name)
                            ),
                        )
                    },
                )?,
            };
            let settings = RunSettings {
                env: plugin_env(&name, live, &grant, &env, crate::env::var_os),
                name,
                executable,
                grant,
                args,
                live,
                timeout: Duration::from_secs(timeout_secs),
                max_calls,
            };
            // Credentials resolve strictly in the host before the
            // plugin spawns: a missing credential fails the run
            // without executing plugin code.
            let http = UreqClient::new(Timeout::default())?.with_debug(debug.clone());
            let (base, credentials) = crate::cli_arms::resolve_obs(instance)?;
            let client = ObsClient::with_base_and_credentials(&http, &base, credentials)?
                .with_debug(debug.clone());
            let mut host = ObsHost {
                client: &client,
                debug: debug.clone(),
            };
            run_plugin_with_host(&settings, &mut host, debug)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_defaults_to_read_only() {
        let grant = Grant::parse(&[]).unwrap();
        assert!(grant.allows(operation_spec("remote.list-projects").unwrap()));
        assert!(!grant.allows(operation_spec("request.accept").unwrap()));
    }

    #[test]
    fn grant_exact_operation_and_class() {
        let grant = Grant::parse(&["request.accept".to_string()]).unwrap();
        assert!(grant.allows(operation_spec("request.accept").unwrap()));
        assert!(!grant.allows(operation_spec("request.decline").unwrap()));
        assert!(!grant.allows(operation_spec("remote.list-projects").unwrap()));
        let grant = Grant::parse(&["read".to_string(), "write".to_string()]).unwrap();
        assert_eq!(grant.granted_operations().len(), OPERATIONS.len());
    }

    #[test]
    fn grant_refuses_unknown_capability() {
        let err = Grant::parse(&["api".to_string()]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("unknown capability"),
            "{}",
            err.context
        );
    }

    #[test]
    fn plugin_names_refuse_paths_and_shapes() {
        assert!(validate_plugin_name("hello-world2").is_ok());
        for bad in [
            "", "../evil", "a/b", "Upper", "-lead", "trail-", "a_b", "a.b",
        ] {
            assert!(validate_plugin_name(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn env_passthrough_refuses_credential_names() {
        assert!(validate_env_passthrough("MY_PLUGIN_CONFIG").is_ok());
        for bad in [
            "GEECTL_OBS_PASSWORD",
            "GEECTL_OBS_PASSWORD_FILE_EXAMPLE",
            "GEECTL_GITEA_TOKEN",
            "GEECTL_FORMAT",
            "MY_TOKEN",
            "API_KEY",
            "SOME_SECRET",
            "SSH_PRIVATE_KEY",
            "1BAD",
            "HAS-DASH",
        ] {
            assert!(validate_env_passthrough(bad).is_err(), "{bad} accepted");
        }
    }

    #[test]
    fn plugin_env_never_carries_credentials() {
        let grant = Grant::parse(&[]).unwrap();
        let env = plugin_env("demo", false, &grant, &["MY_CONFIG".to_string()], |var| {
            Some(OsString::from(format!("value-of-{var}")))
        });
        let names: Vec<&str> = env.iter().map(|(name, _)| name.as_str()).collect();
        for forbidden in [
            "GEECTL_OBS_USERNAME",
            "GEECTL_OBS_PASSWORD",
            "GEECTL_OBS_APIKEY_FILE",
            "GEECTL_GITEA_TOKEN",
            "GEECTL_SCM_TOKEN",
            "GEECTL_DOTENV",
        ] {
            assert!(!names.contains(&forbidden), "{forbidden} in plugin env");
        }
        assert!(names.contains(&"PATH"));
        assert!(names.contains(&"MY_CONFIG"));
        assert!(names.contains(&"GEECTL_PLUGIN_NAME"));
        assert!(names.contains(&"GEECTL_PLUGIN_CAPABILITIES"));
    }

    #[test]
    fn registry_names_are_unique_and_dispatched() {
        let mut names: Vec<&str> = OPERATIONS.iter().map(|spec| spec.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), OPERATIONS.len());
        // Every registry name also appears in the dispatch match:
        // a registry entry without a host arm (or the reverse)
        // fails here instead of at a plugin's first call.
        let source = include_str!("cli_plugin.rs");
        for spec in OPERATIONS {
            let occurrences = source.matches(&format!("\"{}\"", spec.name)).count();
            assert!(
                occurrences >= 2,
                "{} appears {occurrences} times; registry and dispatch drifted",
                spec.name
            );
        }
    }

    /// A host that records calls and answers canned values. Write
    /// operations record a dry-run plan line the way the library
    /// guard does, so the envelope plan is exercised.
    #[derive(Default)]
    struct FakeHost {
        calls: Vec<String>,
        dry_run_seen: Vec<bool>,
    }

    impl OperationHost for FakeHost {
        fn call(
            &mut self,
            op: &str,
            _params: &Value,
            dry_run: &DryRun,
        ) -> Result<Value, GeectlError> {
            self.calls.push(op.to_string());
            self.dry_run_seen.push(dry_run.enabled());
            if op == "request.show" {
                return Err(GeectlError::new(ErrorKind::NotFound, "no such request"));
            }
            dry_run.allow(&format!("perform {op}"));
            Ok(json!({"echo": op}))
        }
    }

    #[cfg(unix)]
    fn write_plugin(dir: &Path, name: &str, script: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(plugin_file_name(name));
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(unix)]
    fn settings(dir: &Path, name: &str, script: &str, grant: Grant, live: bool) -> RunSettings {
        RunSettings {
            name: name.to_string(),
            executable: write_plugin(dir, name, script),
            env: plugin_env(name, live, &grant, &[], |var| {
                // The host environment carries credentials; the
                // allowlist build must drop every one of them. The
                // process basics the script itself needs stay real.
                match var {
                    "PATH" | "HOME" | "LANG" | "LC_ALL" | "LC_CTYPE" | "TMPDIR" => {
                        crate::env::var_os(var)
                    }
                    _ => Some(OsString::from(format!("secret-value-of-{var}"))),
                }
            }),
            grant,
            args: Vec::new(),
            live,
            timeout: Duration::from_secs(10),
            max_calls: DEFAULT_MAX_CALLS,
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_serves_typed_calls_and_audits_them() {
        let dir = crate::obs::test_support::TestTempDir::new("plugin-run");
        let script = r#"#!/bin/sh
read hello
echo '{"type":"ready","protocol":1,"capabilities":["remote.list-projects"]}'
echo '{"type":"call","id":1,"op":"remote.list-projects","params":{}}'
read result
echo '{"type":"done","result":{"saw_hello":true}}'
"#;
        let run = settings(&dir.0, "demo", script, Grant::parse(&[]).unwrap(), false);
        let mut host = FakeHost::default();
        let output = run_plugin_with_host(&run, &mut host, &Debug::disabled()).unwrap();
        assert_eq!(output.exit_code, 0);
        assert_eq!(host.calls, ["remote.list-projects"]);
        assert_eq!(output.payload["calls"], 1);
        assert_eq!(output.payload["audit"][0]["outcome"], "ok");
        assert_eq!(output.payload["audit"][0]["capability"], "read");
        assert_eq!(output.payload["result"]["saw_hello"], true);
        assert_eq!(output.payload["live"], false);
    }

    #[cfg(unix)]
    #[test]
    fn run_refuses_calls_outside_the_grant_without_executing_them() {
        let dir = crate::obs::test_support::TestTempDir::new("plugin-grant");
        let received = dir.0.join("received.jsonl");
        let script = format!(
            r#"#!/bin/sh
read hello
echo '{{"type":"ready","protocol":1}}'
echo '{{"type":"call","id":"a","op":"request.accept","params":{{"id":"7"}}}}'
read refused
echo "$refused" >> '{}'
echo '{{"type":"call","id":"b","op":"remote.api","params":{{}}}}'
read unknown
echo "$unknown" >> '{}'
echo '{{"type":"call","id":"b","op":"remote.list-projects","params":{{}}}}'
read duplicate
echo "$duplicate" >> '{}'
echo '{{"type":"done","result":null}}'
"#,
            received.display(),
            received.display(),
            received.display()
        );
        let run = settings(&dir.0, "demo", &script, Grant::parse(&[]).unwrap(), true);
        let mut host = FakeHost::default();
        let output = run_plugin_with_host(&run, &mut host, &Debug::disabled()).unwrap();
        assert_eq!(output.exit_code, 0);
        assert!(
            host.calls.is_empty(),
            "refused calls executed: {:?}",
            host.calls
        );
        let outcomes: Vec<&str> = output.payload["audit"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["outcome"].as_str().unwrap())
            .collect();
        assert_eq!(outcomes, ["refused", "refused", "refused"]);
        let received = std::fs::read_to_string(&received).unwrap();
        assert!(received.contains("outside the grant"), "{received}");
        assert!(received.contains("unknown operation"), "{received}");
        assert!(received.contains("duplicate call id"), "{received}");
    }

    #[cfg(unix)]
    #[test]
    fn write_calls_are_dry_run_until_live() {
        let dir = crate::obs::test_support::TestTempDir::new("plugin-dry");
        let received = dir.0.join("received.jsonl");
        let script = format!(
            r#"#!/bin/sh
read hello
echo '{{"type":"ready","protocol":1,"capabilities":["request.accept"]}}'
echo '{{"type":"call","id":1,"op":"request.accept","params":{{"id":"7"}}}}'
read result
echo "$result" >> '{}'
echo '{{"type":"done","result":null}}'
"#,
            received.display()
        );
        let grant = Grant::parse(&["request.accept".to_string()]).unwrap();
        let run = settings(&dir.0, "demo", &script, grant, false);
        let mut host = FakeHost::default();
        let output = run_plugin_with_host(&run, &mut host, &Debug::disabled()).unwrap();
        assert_eq!(host.dry_run_seen, [true]);
        assert_eq!(output.payload["audit"][0]["dry_run"], true);
        let received = std::fs::read_to_string(&received).unwrap();
        assert!(received.contains("\"dry_run\":true"), "{received}");
        assert!(
            received.contains("would: perform request.accept"),
            "{received}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn plugin_environment_carries_no_credentials() {
        let dir = crate::obs::test_support::TestTempDir::new("plugin-env");
        let script = r#"#!/bin/sh
read hello
echo '{"type":"ready","protocol":1}'
printf '{"type":"done","result":{"password":"%s","token":"%s","dotenv":"%s","plugin":"%s","live":"%s"}}\n' "${GEECTL_OBS_PASSWORD:-unset}" "${GEECTL_GITEA_TOKEN:-unset}" "${GEECTL_DOTENV:-unset}" "$GEECTL_PLUGIN_NAME" "$GEECTL_PLUGIN_LIVE"
"#;
        let run = settings(&dir.0, "demo", script, Grant::parse(&[]).unwrap(), false);
        let mut host = FakeHost::default();
        let output = run_plugin_with_host(&run, &mut host, &Debug::disabled()).unwrap();
        assert_eq!(output.payload["result"]["password"], "unset");
        assert_eq!(output.payload["result"]["token"], "unset");
        assert_eq!(output.payload["result"]["dotenv"], "unset");
        assert_eq!(output.payload["result"]["plugin"], "demo");
        assert_eq!(output.payload["result"]["live"], "0");
    }

    #[cfg(unix)]
    #[test]
    fn ready_capabilities_outside_the_grant_refuse_the_run() {
        let dir = crate::obs::test_support::TestTempDir::new("plugin-ready");
        let script = r#"#!/bin/sh
read hello
echo '{"type":"ready","protocol":1,"capabilities":["request.accept"]}'
echo '{"type":"call","id":1,"op":"request.accept","params":{"id":"7"}}'
"#;
        let run = settings(&dir.0, "demo", script, Grant::parse(&[]).unwrap(), true);
        let mut host = FakeHost::default();
        let err = run_plugin_with_host(&run, &mut host, &Debug::disabled()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(host.calls.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn protocol_violations_and_timeouts_fail_the_run() {
        let dir = crate::obs::test_support::TestTempDir::new("plugin-proto");
        let garbage = "#!/bin/sh\nread hello\necho 'not json'\n";
        let run = settings(&dir.0, "demo", garbage, Grant::parse(&[]).unwrap(), false);
        let mut host = FakeHost::default();
        let err = run_plugin_with_host(&run, &mut host, &Debug::disabled()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("protocol violation"),
            "{}",
            err.context
        );

        // A protocol violation kills the plugin at once; the host
        // does not wait out the run bound for it to exit.
        let garbage_sleeper = "#!/bin/sh\nread hello\necho 'not json'\nsleep 30\n";
        let run = settings(
            &dir.0,
            "demo2",
            garbage_sleeper,
            Grant::parse(&[]).unwrap(),
            false,
        );
        let started = Instant::now();
        let err = run_plugin_with_host(&run, &mut host, &Debug::disabled()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(started.elapsed() < Duration::from_secs(5));

        let sleeper = "#!/bin/sh\nread hello\nsleep 30\n";
        let mut run = settings(&dir.0, "slow", sleeper, Grant::parse(&[]).unwrap(), false);
        run.timeout = Duration::from_millis(300);
        let err = run_plugin_with_host(&run, &mut host, &Debug::disabled()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Timeout);
    }

    #[cfg(unix)]
    #[test]
    fn host_errors_reach_the_plugin_as_typed_envelopes() {
        let dir = crate::obs::test_support::TestTempDir::new("plugin-error");
        let received = dir.0.join("received.jsonl");
        let script = format!(
            r#"#!/bin/sh
read hello
echo '{{"type":"ready","protocol":1}}'
echo '{{"type":"call","id":9,"op":"request.show","params":{{"id":"7"}}}}'
read result
echo "$result" >> '{}'
echo '{{"type":"done","result":null}}'
"#,
            received.display()
        );
        let run = settings(&dir.0, "demo", &script, Grant::parse(&[]).unwrap(), false);
        let mut host = FakeHost::default();
        let output = run_plugin_with_host(&run, &mut host, &Debug::disabled()).unwrap();
        assert_eq!(output.payload["audit"][0]["outcome"], "error");
        let received = std::fs::read_to_string(&received).unwrap();
        assert!(received.contains("\"ok\":false"), "{received}");
        assert!(received.contains("not_found"), "{received}");
    }

    #[cfg(unix)]
    #[test]
    fn discovery_finds_first_executable_per_name() {
        let dir = crate::obs::test_support::TestTempDir::new("plugin-discover");
        let other = crate::obs::test_support::TestTempDir::new("plugin-discover2");
        write_plugin(&dir.0, "alpha", "#!/bin/sh\n");
        write_plugin(&other.0, "alpha", "#!/bin/sh\n");
        write_plugin(&other.0, "beta", "#!/bin/sh\n");
        // A non-executable geectl-* file and an invalid name are
        // not plugins.
        std::fs::write(dir.0.join("geectl-notexec"), "x").unwrap();
        write_plugin(&dir.0, "Bad_Name", "#!/bin/sh\n");
        let dirs = vec![dir.0.clone(), other.0.clone()];
        let found = discover_plugins(&dirs);
        let names: Vec<&str> = found.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["alpha", "beta"]);
        assert_eq!(found[0].1, dir.0.join("geectl-alpha"));
        assert_eq!(
            resolve_plugin("beta", &dirs),
            Some(other.0.join("geectl-beta"))
        );
        assert_eq!(resolve_plugin("missing", &dirs), None);
    }
}
