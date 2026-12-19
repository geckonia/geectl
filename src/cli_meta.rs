//! `meta` — the unified meta-write command group: set the meta of
//! an OBS project, an OBS package, or a Gitea repository as one
//! operation, plus the OBS-only attribute, pattern, user, and
//! group meta leaves and meta blame.
//!
//! Thin over `MetaClient` like the OBS groups are over `ObsClient`:
//! the flags mirror the library parameters, the JSON payload carries
//! the typed values, and the text renderer prints the same values in
//! a human-readable form.
//!
//! One operation for both backends: the target selects the backend
//! — `--project` (with `--package` for a package) writes OBS meta,
//! `--repo` writes Gitea repo settings — and the fields are the
//! same on either arm: `--description` and `--url` (the repository
//! website on the Gitea arm). Only the given fields change; the
//! rest of the meta is kept as it is. `--clear description` /
//! `--clear url` clears a field instead of setting it, and no flag
//! names a field the other backend cannot set:
//! the OBS title, scmsync, devel project, and persons stay on
//! `remote set-project-meta` / `remote set-package-meta` — except
//! `--from-file`, which writes a whole OBS meta from the typed
//! JSON `remote project-meta` / `remote package-meta` emits
//! (Gitea has no whole-file meta concept, so the flag has no
//! Gitea arm).
//!
//! The write is dry-run by default and mutates only with the
//! global `--live`. Credentials resolve once per call: a missing
//! credential fails closed naming it, in dry-run as in live runs.
//! A half-set or malformed credential fails fast in dry-run too.
//! The Gitea token resolves per URL — the matching alias's
//! variables from the config file's `[instances]` table, else the
//! plain variables — so the leaf works with the credential
//! resolution on main; it assumes no login scheme beyond that.
//!
//! Coordinate header (design rule 1): every text rendering opens
//! with one header line echoing the query coordinates (`project:
//! …`, `project: … package: …`, `owner: … repo: …`).
//!
//! Documented omissions (not gaps): the text carries the fields
//! as `name: value` entries, like the `remote` set-meta leaves;
//! the JSON payload remains the complete record in every case.

use crate::cli_remote::{read_package_meta_file, read_project_meta_file};
use crate::debug::Debug;
use crate::error::{ErrorKind, GeectlError};
use crate::gitea::parse_gitea_repo;
use crate::meta::{MetaClient, MetaFields, MetaTarget, SetMeta, WholeMeta};
use crate::obs::{
    AttributeTarget, DevelGuardBypass, DryRun, GroupMeta, GroupMetaFields, MetaBlame,
    MetaBlameTarget, ObsAttribute, PatternEntry, UserMeta, UserMetaFields,
};
use crate::plan::{dry_run_skip_result_line, mutation_result, plan_bypass_suffix};
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use std::path::PathBuf;

/// The `meta` subcommands. One operation for both backends: the
/// target selects the backend.
#[derive(Debug, Subcommand)]
pub enum MetaCommand {
    /// Set the meta of an OBS project, an OBS package, or a Gitea
    /// repository: the description and/or URL, or the whole meta
    /// from a file on the OBS arm. The target selects the backend:
    /// `--project` (with `--package` for a package) writes OBS
    /// meta, `--repo` writes Gitea repo settings. A mutation:
    /// dry-run is the default (only the plan is printed); `--live`
    /// performs the write. Field flags change only the given
    /// fields; the rest of the meta is kept as it is.
    /// `--clear description` / `--clear url` clears a field
    /// instead of setting it.
    /// `--from-file` instead replaces the whole meta: fields the
    /// file omits are cleared.
    Set(SetMetaArgs),
    /// Show the attributes of an OBS project or package, or one
    /// named attribute (`NAMESPACE:NAME`). `--with-defaults`
    /// includes default attribute values, `--with-project` (a
    /// package target only) also shows the project attributes.
    /// OBS only.
    AttributeShow(AttributeShowArgs),
    /// Set an attribute (`NAMESPACE:NAME`) of an OBS project or
    /// package to the given values, replacing the current ones;
    /// no `--value` creates the attribute without values. A
    /// mutation: dry-run is the default; `--live` performs the
    /// write. OBS only.
    AttributeSet(AttributeSetArgs),
    /// Add values to an attribute (`NAMESPACE:NAME`) of an OBS
    /// project or package, keeping the current values; values
    /// already present are not duplicated. A mutation: dry-run
    /// is the default; `--live` performs the write. OBS only.
    AttributeAdd(AttributeAddArgs),
    /// Delete an attribute (`NAMESPACE:NAME`) from an OBS
    /// project or package. A mutation: dry-run is the default;
    /// `--live` performs the delete. OBS only.
    AttributeDelete(AttributeDeleteArgs),
    /// List the patterns of an OBS project. OBS only.
    PatternList(PatternListArgs),
    /// Show one pattern of an OBS project as its XML document.
    /// OBS only.
    PatternShow(PatternShowArgs),
    /// Write a pattern of an OBS project from a file holding the
    /// pattern XML; the document's `<name>` must match
    /// `--pattern`. A mutation: dry-run is the default; `--live`
    /// performs the write. OBS only.
    PatternSet(PatternSetArgs),
    /// Delete a pattern from an OBS project. A mutation:
    /// dry-run is the default; `--live` performs the delete.
    /// OBS only.
    PatternDelete(PatternDeleteArgs),
    /// Show the user meta of an OBS login. OBS only.
    UserShow(UserShowArgs),
    /// Edit the user meta of an OBS login: the given fields
    /// change, the rest of the document is kept.
    /// `--watch-project` replaces the watched projects (watched
    /// packages and requests stay). A mutation: dry-run is the
    /// default; `--live` performs the write. OBS only.
    UserSet(UserSetArgs),
    /// Show the group meta of an OBS group. OBS only.
    GroupShow(GroupShowArgs),
    /// Edit the group meta of an OBS group: the given fields
    /// change, the rest of the document is kept; the title does
    /// not change. A mutation: dry-run is the default; `--live`
    /// performs the write. OBS only.
    GroupSet(GroupSetArgs),
    /// Show the blame annotation of a meta document: who
    /// introduced each line, at which revision. The target is
    /// the project meta, the package meta with `--package`, the
    /// project config with `--prjconf`, or the attributes with
    /// `--attributes` / one attribute with `--attribute
    /// NAMESPACE:NAME`. OBS only.
    Blame(BlameArgs),
}

/// A field `meta set --clear` can clear. A closed enum: clap
/// rejects any other spelling at parse time, and the mapping
/// below cannot silently drop an unknown value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum ClearField {
    Description,
    Url,
}

/// Arguments for `meta set`.
#[derive(Debug, Args)]
pub struct SetMetaArgs {
    /// The OBS project whose meta to set.
    #[arg(long, conflicts_with = "repo")]
    project: Option<String>,
    /// The OBS package in `--project` whose meta to set; the
    /// project meta when omitted.
    #[arg(long, requires = "project")]
    package: Option<String>,
    /// The Gitea repository, as `owner/repo`, whose settings to set.
    #[arg(long, conflicts_with = "project")]
    repo: Option<String>,
    /// A short description.
    #[arg(long, conflicts_with = "from_file")]
    description: Option<String>,
    /// A URL with more information; the repository website on the
    /// Gitea arm.
    #[arg(long, conflicts_with = "from_file")]
    url: Option<String>,
    /// Clear a field instead of setting it: `description` or
    /// `url`. Repeatable; refused together with setting the same
    /// field.
    #[arg(long, value_enum, conflicts_with = "from_file")]
    clear: Vec<ClearField>,
    /// Write the given meta file as the whole meta instead of
    /// setting fields: the file is the typed JSON `remote
    /// project-meta` / `remote package-meta` emits (an OBS XML
    /// document stays accepted as a legacy format). OBS targets
    /// only: Gitea has no whole-file meta concept. Fields the file
    /// omits are cleared. Conflicts with --description, --url and
    /// --clear.
    #[arg(long, conflicts_with_all = ["description", "url", "clear"])]
    from_file: Option<PathBuf>,
    /// Bypass the opt-in devel-project write guard
    /// (`GEECTL_GUARD_DEVEL_WRITES=1`): write the meta into
    /// the package's devel project directly. Without it, an
    /// opted-in guard refuses the write. OBS package arm only:
    /// the project and Gitea arms carry no devel mapping.
    #[arg(long)]
    force: bool,
}

/// The attribute target flags shared by the attribute leaves.
#[derive(Debug, Args)]
pub struct AttributeTargetArgs {
    /// The OBS project holding the attribute.
    #[arg(long)]
    project: String,
    /// The OBS package in `--project` holding the attribute; the
    /// project attribute when omitted.
    #[arg(long)]
    package: Option<String>,
    /// A subpackage of `--package` holding the attribute.
    #[arg(long, requires = "package")]
    subpackage: Option<String>,
}

impl AttributeTargetArgs {
    fn target(&self) -> Result<AttributeTarget, GeectlError> {
        AttributeTarget::new(
            &self.project,
            self.package.as_deref(),
            self.subpackage.as_deref(),
        )
    }
}

/// Arguments for `meta attribute-show`.
#[derive(Debug, Args)]
pub struct AttributeShowArgs {
    #[command(flatten)]
    target: AttributeTargetArgs,
    /// Show only this attribute, as `NAMESPACE:NAME`.
    #[arg(long)]
    attribute: Option<String>,
    /// Include default attribute values.
    #[arg(long)]
    with_defaults: bool,
    /// Also show the project attributes (a package target only).
    #[arg(long)]
    with_project: bool,
}

/// Arguments for `meta attribute-set`.
#[derive(Debug, Args)]
pub struct AttributeSetArgs {
    #[command(flatten)]
    target: AttributeTargetArgs,
    /// The attribute to set, as `NAMESPACE:NAME`.
    #[arg(long)]
    attribute: String,
    /// A value to set. Repeatable; no `--value` creates the
    /// attribute without values.
    #[arg(long = "value")]
    values: Vec<String>,
}

/// Arguments for `meta attribute-add`.
#[derive(Debug, Args)]
pub struct AttributeAddArgs {
    #[command(flatten)]
    target: AttributeTargetArgs,
    /// The attribute to add values to, as `NAMESPACE:NAME`.
    #[arg(long)]
    attribute: String,
    /// A value to add. Repeatable; at least one is required.
    #[arg(long = "value", required = true)]
    values: Vec<String>,
}

/// Arguments for `meta attribute-delete`.
#[derive(Debug, Args)]
pub struct AttributeDeleteArgs {
    #[command(flatten)]
    target: AttributeTargetArgs,
    /// The attribute to delete, as `NAMESPACE:NAME`.
    #[arg(long)]
    attribute: String,
}

/// Arguments for `meta pattern-list`.
#[derive(Debug, Args)]
pub struct PatternListArgs {
    /// The OBS project holding the patterns.
    #[arg(long)]
    project: String,
}

/// Arguments for `meta pattern-show`.
#[derive(Debug, Args)]
pub struct PatternShowArgs {
    /// The OBS project holding the pattern.
    #[arg(long)]
    project: String,
    /// The pattern name.
    #[arg(long)]
    pattern: String,
}

/// Arguments for `meta pattern-set`.
#[derive(Debug, Args)]
pub struct PatternSetArgs {
    /// The OBS project holding the pattern.
    #[arg(long)]
    project: String,
    /// The pattern name; the file's `<name>` must match it.
    #[arg(long)]
    pattern: String,
    /// The file holding the pattern XML document.
    #[arg(long)]
    from_file: PathBuf,
}

/// Arguments for `meta pattern-delete`.
#[derive(Debug, Args)]
pub struct PatternDeleteArgs {
    /// The OBS project holding the pattern.
    #[arg(long)]
    project: String,
    /// The pattern name.
    #[arg(long)]
    pattern: String,
}

/// Arguments for `meta user-show`.
#[derive(Debug, Args)]
pub struct UserShowArgs {
    /// The OBS login.
    login: String,
}

/// Arguments for `meta user-set`.
#[derive(Debug, Args)]
pub struct UserSetArgs {
    /// The OBS login.
    login: String,
    /// The real name to set.
    #[arg(long, conflicts_with = "clear_realname")]
    realname: Option<String>,
    /// Clear the real name.
    #[arg(long)]
    clear_realname: bool,
    /// The email address to set.
    #[arg(long, conflicts_with = "clear_email")]
    email: Option<String>,
    /// Clear the email address.
    #[arg(long)]
    clear_email: bool,
    /// A watched project. Repeatable; replaces the watched
    /// projects (watched packages and requests stay).
    #[arg(long = "watch-project")]
    watch_projects: Vec<String>,
}

/// Arguments for `meta group-show`.
#[derive(Debug, Args)]
pub struct GroupShowArgs {
    /// The OBS group title.
    title: String,
}

/// Arguments for `meta group-set`.
#[derive(Debug, Args)]
pub struct GroupSetArgs {
    /// The OBS group title.
    title: String,
    /// The email address to set.
    #[arg(long, conflicts_with = "clear_email")]
    email: Option<String>,
    /// Clear the email address.
    #[arg(long)]
    clear_email: bool,
    /// A login to add as a member. Repeatable.
    #[arg(long = "add-member")]
    add_members: Vec<String>,
    /// A login to remove from the members. Repeatable.
    #[arg(long = "remove-member")]
    remove_members: Vec<String>,
    /// A login to add as a maintainer. Repeatable.
    #[arg(long = "add-maintainer")]
    add_maintainers: Vec<String>,
    /// A login to remove from the maintainers. Repeatable.
    #[arg(long = "remove-maintainer")]
    remove_maintainers: Vec<String>,
}

/// Arguments for `meta blame`.
#[derive(Debug, Args)]
pub struct BlameArgs {
    /// The OBS project whose meta to blame.
    #[arg(long)]
    project: String,
    /// Blame the meta of this package in `--project` instead of
    /// the project meta.
    #[arg(long, conflicts_with = "prjconf")]
    package: Option<String>,
    /// A subpackage of `--package`; attribute blame only.
    #[arg(long, requires = "package", conflicts_with = "prjconf")]
    subpackage: Option<String>,
    /// Blame the project config instead of the project meta.
    #[arg(long, conflicts_with_all = ["package", "attribute", "attributes"])]
    prjconf: bool,
    /// Blame this attribute, as `NAMESPACE:NAME`, instead of
    /// the meta.
    #[arg(long, conflicts_with_all = ["prjconf", "attributes"])]
    attribute: Option<String>,
    /// Blame the attributes instead of the meta.
    #[arg(long, conflicts_with_all = ["prjconf", "attribute"])]
    attributes: bool,
}

/// Run a `meta` command, returning the JSON payload and its text
/// rendering.
pub fn run_meta(
    command: MetaCommand,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<(Value, String), GeectlError> {
    match command {
        MetaCommand::Set(args) => {
            // The target flag is routing: it decides which
            // client the gate resolves. The --repo value parses
            // inside the Gitea arm, after the client resolves;
            // the file read, the Gitea refusal, and the field
            // validation all run after the gate, inside each arm.
            let route = set_meta_route(&args)?;
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            let (set, field_list) = if let Some(path) = &args.from_file {
                // The whole-file write: the file's typed meta
                // replaces the target's, fields it omits cleared.
                // A Gitea target has no whole-file concept, so the
                // flag refuses — after the Gitea client resolves.
                let set = match &route {
                    SetMetaRoute::ObsProject { .. } | SetMetaRoute::ObsPackage { .. } => {
                        crate::cli_arms::with_obs(debug, instance, |obs| {
                            let target = route.obs_target();
                            let whole = match &target {
                                MetaTarget::ObsProject { .. } => {
                                    WholeMeta::Project(read_project_meta_file(path)?)
                                }
                                MetaTarget::ObsPackage { .. } => {
                                    WholeMeta::Package(read_package_meta_file(path)?)
                                }
                                MetaTarget::GiteaRepo { .. } => {
                                    unreachable!("this arm runs only for OBS targets")
                                }
                            };
                            let client = MetaClient::new(Some(obs), None);
                            client.set_whole_meta(
                                &target,
                                whole,
                                &dry_run,
                                DevelGuardBypass::from_flag(args.force),
                            )
                        })?
                    }
                    SetMetaRoute::GiteaRepo { .. } => {
                        crate::cli_arms::with_gitea(debug, instance, |_gitea| {
                            Err(GeectlError::new(
                                ErrorKind::InvalidInput,
                                "meta set --from-file has no Gitea arm: Gitea has no whole-file meta concept — repo settings are field-wise only, use --description/--url",
                            ))
                        })?
                    }
                };
                (set, vec![format!("from-file: {}", path.display())])
            } else {
                let fields = MetaFields {
                    description: args.description.clone(),
                    url: args.url.clone(),
                    clear_description: args.clear.contains(&ClearField::Description),
                    clear_url: args.clear.contains(&ClearField::Url),
                };
                let (set, field_list) = match &route {
                    SetMetaRoute::ObsProject { .. } | SetMetaRoute::ObsPackage { .. } => {
                        crate::cli_arms::with_obs(debug, instance, |obs| {
                            let target = route.obs_target();
                            fields.validate()?;
                            let field_list = fields.field_list();
                            let client = MetaClient::new(Some(obs), None);
                            let set = client.set_meta(
                                &target,
                                &fields,
                                &dry_run,
                                DevelGuardBypass::from_flag(args.force),
                            )?;
                            Ok((set, field_list))
                        })?
                    }
                    SetMetaRoute::GiteaRepo { repo } => {
                        crate::cli_arms::with_gitea(debug, instance, |gitea| {
                            // The --repo value parses after the
                            // Gitea client resolves.
                            let (owner, repo) = parse_gitea_repo(repo)?;
                            let target = MetaTarget::GiteaRepo { owner, repo };
                            fields.validate()?;
                            let field_list = fields.field_list();
                            let client = MetaClient::new(None, Some(gitea));
                            let set = client.set_meta(
                                &target,
                                &fields,
                                &dry_run,
                                DevelGuardBypass::from_flag(args.force),
                            )?;
                            Ok((set, field_list))
                        })?
                    }
                };
                (set, field_list)
            };
            let plan = if dry_run.enabled() {
                Some(dry_run.plan())
            } else {
                None
            };
            Ok(meta_set_result(
                &set,
                &field_list,
                DevelGuardBypass::from_flag(args.force),
                dry_run.enabled(),
                plan,
            ))
        }
        MetaCommand::AttributeShow(args) => {
            let target = args.target.target()?;
            let attributes = crate::cli_arms::with_obs(debug, instance, |obs| {
                obs.attributes(
                    &target,
                    args.attribute.as_deref(),
                    args.with_defaults,
                    args.with_project,
                )
            })?;
            Ok(attribute_show_result(&target, &attributes))
        }
        MetaCommand::AttributeSet(args) => {
            let target = args.target.target()?;
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            crate::cli_arms::with_obs(debug, instance, |obs| {
                obs.set_attribute(&target, &args.attribute, &args.values, &dry_run)
            })?;
            Ok(attribute_mutation_result(
                &target,
                &args.attribute,
                &args.values,
                "set",
                &dry_run,
            ))
        }
        MetaCommand::AttributeAdd(args) => {
            let target = args.target.target()?;
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            let merged = crate::cli_arms::with_obs(debug, instance, |obs| {
                obs.add_attribute_values(&target, &args.attribute, &args.values, &dry_run)
            })?;
            Ok(attribute_mutation_result(
                &target,
                &args.attribute,
                &merged,
                "add values to",
                &dry_run,
            ))
        }
        MetaCommand::AttributeDelete(args) => {
            let target = args.target.target()?;
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            crate::cli_arms::with_obs(debug, instance, |obs| {
                obs.delete_attribute(&target, &args.attribute, &dry_run)
            })?;
            Ok(attribute_mutation_result(
                &target,
                &args.attribute,
                &[],
                "delete",
                &dry_run,
            ))
        }
        MetaCommand::PatternList(args) => {
            let patterns =
                crate::cli_arms::with_obs(debug, instance, |obs| obs.list_patterns(&args.project))?;
            Ok(pattern_list_result(&args.project, &patterns))
        }
        MetaCommand::PatternShow(args) => {
            let content = crate::cli_arms::with_obs(debug, instance, |obs| {
                obs.show_pattern(&args.project, &args.pattern)
            })?;
            Ok(pattern_show_result(&args.project, &args.pattern, &content))
        }
        MetaCommand::PatternSet(args) => {
            let content = std::fs::read_to_string(&args.from_file).map_err(|err| {
                GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("cannot read {}: {err}", args.from_file.display()),
                )
            })?;
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            crate::cli_arms::with_obs(debug, instance, |obs| {
                obs.set_pattern(&args.project, &args.pattern, &content, &dry_run)
            })?;
            Ok(pattern_mutation_result(
                &args.project,
                &args.pattern,
                "set",
                &dry_run,
            ))
        }
        MetaCommand::PatternDelete(args) => {
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            crate::cli_arms::with_obs(debug, instance, |obs| {
                obs.delete_pattern(&args.project, &args.pattern, &dry_run)
            })?;
            Ok(pattern_mutation_result(
                &args.project,
                &args.pattern,
                "delete",
                &dry_run,
            ))
        }
        MetaCommand::UserShow(args) => {
            let user =
                crate::cli_arms::with_obs(debug, instance, |obs| obs.user_meta(&args.login))?;
            Ok(user_result(&user, None))
        }
        MetaCommand::UserSet(args) => {
            let fields = UserMetaFields {
                realname: args.realname.clone(),
                clear_realname: args.clear_realname,
                email: args.email.clone(),
                clear_email: args.clear_email,
                watchlist_projects: if args.watch_projects.is_empty() {
                    None
                } else {
                    Some(args.watch_projects.clone())
                },
            };
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            let (user, changed) = crate::cli_arms::with_obs(debug, instance, |obs| {
                obs.set_user_meta(&args.login, &fields, &dry_run)
            })?;
            Ok(user_result(&user, Some((changed, &dry_run))))
        }
        MetaCommand::GroupShow(args) => {
            let group =
                crate::cli_arms::with_obs(debug, instance, |obs| obs.group_meta(&args.title))?;
            Ok(group_result(&group, None))
        }
        MetaCommand::GroupSet(args) => {
            let fields = GroupMetaFields {
                email: args.email.clone(),
                clear_email: args.clear_email,
                add_members: args.add_members.clone(),
                remove_members: args.remove_members.clone(),
                add_maintainers: args.add_maintainers.clone(),
                remove_maintainers: args.remove_maintainers.clone(),
            };
            let dry_run = DryRun::new(!live).with_debug(debug.clone());
            let (group, changed) = crate::cli_arms::with_obs(debug, instance, |obs| {
                obs.set_group_meta(&args.title, &fields, &dry_run)
            })?;
            Ok(group_result(&group, Some((changed, &dry_run))))
        }
        MetaCommand::Blame(args) => {
            let target = blame_target(&args)?;
            let blame = crate::cli_arms::with_obs(debug, instance, |obs| obs.meta_blame(&target))?;
            Ok(blame_result(&target, &blame))
        }
    }
}

/// The coordinate header for an attribute target (design rule 1).
fn attribute_header(target: &AttributeTarget) -> String {
    let mut header = format!("project: {}", target.project);
    if let Some(package) = &target.package {
        header.push_str(&format!(" package: {package}"));
    }
    if let Some(subpackage) = &target.subpackage {
        header.push_str(&format!(" subpackage: {subpackage}"));
    }
    header
}

fn attribute_json(attribute: &ObsAttribute) -> Value {
    json!({
        "namespace": attribute.namespace,
        "name": attribute.name,
        "attribute": attribute.qualified_name(),
        "values": attribute.values,
    })
}

fn attribute_show_result(target: &AttributeTarget, attributes: &[ObsAttribute]) -> (Value, String) {
    let payload = json!({
        "backend": "obs",
        "project": target.project,
        "package": target.package,
        "subpackage": target.subpackage,
        "attributes": attributes.iter().map(attribute_json).collect::<Vec<_>>(),
    });
    let mut lines = vec![attribute_header(target)];
    for attribute in attributes {
        lines.push(format!(
            "{}: {}",
            attribute.qualified_name(),
            attribute.values.join(", ")
        ));
    }
    (payload, lines.join("\n"))
}

fn attribute_mutation_result(
    target: &AttributeTarget,
    attribute: &str,
    values: &[String],
    verb: &str,
    dry_run: &DryRun,
) -> (Value, String) {
    let payload = json!({
        "backend": "obs",
        "project": target.project,
        "package": target.package,
        "subpackage": target.subpackage,
        "attribute": attribute,
        "values": values,
    });
    let plan = dry_run.enabled().then(|| dry_run.plan());
    let result_line = if dry_run.enabled() {
        format!(
            "dry-run: would {verb} attribute {attribute} of {}",
            target.describe()
        )
    } else {
        format!("{verb} attribute {attribute} of {}", target.describe())
    };
    mutation_result(
        payload,
        attribute_header(target),
        result_line,
        dry_run.enabled(),
        plan,
    )
}

fn pattern_list_result(project: &str, patterns: &[PatternEntry]) -> (Value, String) {
    let payload = json!({
        "backend": "obs",
        "project": project,
        "patterns": patterns.iter().map(|pattern| json!({
            "name": pattern.name,
            "md5": pattern.md5,
            "size": pattern.size,
        })).collect::<Vec<_>>(),
    });
    let mut lines = vec![format!("project: {project}")];
    for pattern in patterns {
        lines.push(format!("pattern: {}", pattern.name));
    }
    (payload, lines.join("\n"))
}

fn pattern_show_result(project: &str, pattern: &str, content: &str) -> (Value, String) {
    let payload = json!({
        "backend": "obs",
        "project": project,
        "pattern": pattern,
        "content": content,
    });
    let text = format!(
        "project: {project} pattern: {pattern}\n{}",
        content.trim_end()
    );
    (payload, text)
}

fn pattern_mutation_result(
    project: &str,
    pattern: &str,
    verb: &str,
    dry_run: &DryRun,
) -> (Value, String) {
    let payload = json!({
        "backend": "obs",
        "project": project,
        "pattern": pattern,
    });
    let plan = dry_run.enabled().then(|| dry_run.plan());
    let result_line = if dry_run.enabled() {
        format!("dry-run: would {verb} pattern {pattern} of {project}")
    } else {
        format!("{verb} pattern {pattern} of {project}")
    };
    mutation_result(
        payload,
        format!("project: {project} pattern: {pattern}"),
        result_line,
        dry_run.enabled(),
        plan,
    )
}

/// The user result: a read carries no dry-run fields; a write
/// carries `changed` and the plan, and the result line names the
/// skip when nothing changed.
fn user_result(user: &UserMeta, write: Option<(bool, &DryRun)>) -> (Value, String) {
    let payload = json!({
        "backend": "obs",
        "login": user.login,
        "email": user.email,
        "realname": user.realname,
        "state": user.state,
        "global_roles": user.global_roles,
        "watchlist_projects": user.watchlist_projects,
    });
    let mut lines = vec![format!("login: {}", user.login)];
    if let Some(email) = &user.email {
        lines.push(format!("email: {email}"));
    }
    if let Some(realname) = &user.realname {
        lines.push(format!("realname: {realname}"));
    }
    if !user.state.is_empty() {
        lines.push(format!("state: {}", user.state));
    }
    if !user.global_roles.is_empty() {
        lines.push(format!("global_roles: {}", user.global_roles.join(", ")));
    }
    if !user.watchlist_projects.is_empty() {
        lines.push(format!(
            "watchlist_projects: {}",
            user.watchlist_projects.join(", ")
        ));
    }
    match write {
        None => (payload, lines.join("\n")),
        Some((changed, dry_run)) => {
            let mut payload = payload;
            payload["changed"] = json!(changed);
            let plan = dry_run.enabled().then(|| dry_run.plan());
            let result_line = match (dry_run.enabled(), changed) {
                (true, true) => format!("dry-run: would edit user meta of {}", user.login),
                (true, false) => {
                    format!(
                        "dry-run: would skip: user meta of {} already matches",
                        user.login
                    )
                }
                (false, true) => format!("edit user meta of {}", user.login),
                (false, false) => {
                    format!("skip: user meta of {} already matches", user.login)
                }
            };
            let (payload, text) = mutation_result(
                payload,
                lines.join("\n"),
                result_line,
                dry_run.enabled(),
                plan,
            );
            (payload, text)
        }
    }
}

/// The group result, shaped like [`user_result`].
fn group_result(group: &GroupMeta, write: Option<(bool, &DryRun)>) -> (Value, String) {
    let payload = json!({
        "backend": "obs",
        "title": group.title,
        "email": group.email,
        "maintainers": group.maintainers,
        "members": group.members,
    });
    let mut lines = vec![format!("group: {}", group.title)];
    if let Some(email) = &group.email {
        lines.push(format!("email: {email}"));
    }
    if !group.maintainers.is_empty() {
        lines.push(format!("maintainers: {}", group.maintainers.join(", ")));
    }
    if !group.members.is_empty() {
        lines.push(format!("members: {}", group.members.join(", ")));
    }
    match write {
        None => (payload, lines.join("\n")),
        Some((changed, dry_run)) => {
            let mut payload = payload;
            payload["changed"] = json!(changed);
            let plan = dry_run.enabled().then(|| dry_run.plan());
            let result_line = match (dry_run.enabled(), changed) {
                (true, true) => format!("dry-run: would edit group meta of {}", group.title),
                (true, false) => {
                    format!(
                        "dry-run: would skip: group meta of {} already matches",
                        group.title
                    )
                }
                (false, true) => format!("edit group meta of {}", group.title),
                (false, false) => {
                    format!("skip: group meta of {} already matches", group.title)
                }
            };
            mutation_result(
                payload,
                lines.join("\n"),
                result_line,
                dry_run.enabled(),
                plan,
            )
        }
    }
}

fn blame_target(args: &BlameArgs) -> Result<MetaBlameTarget, GeectlError> {
    if args.prjconf {
        return Ok(MetaBlameTarget::Prjconf {
            project: args.project.clone(),
        });
    }
    if args.attributes || args.attribute.is_some() {
        return Ok(MetaBlameTarget::Attribute {
            target: AttributeTarget::new(
                &args.project,
                args.package.as_deref(),
                args.subpackage.as_deref(),
            )?,
            attribute: args.attribute.clone(),
        });
    }
    if args.subpackage.is_some() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "meta blame --subpackage blames attributes: add --attributes or --attribute",
        ));
    }
    Ok(match &args.package {
        Some(package) => MetaBlameTarget::Package {
            project: args.project.clone(),
            package: package.clone(),
        },
        None => MetaBlameTarget::Project {
            project: args.project.clone(),
        },
    })
}

fn blame_result(target: &MetaBlameTarget, blame: &MetaBlame) -> (Value, String) {
    let (kind, header) = match target {
        MetaBlameTarget::Project { project } => ("project", format!("project: {project}")),
        MetaBlameTarget::Package { project, package } => {
            ("package", format!("project: {project} package: {package}"))
        }
        MetaBlameTarget::Prjconf { project } => {
            ("prjconf", format!("project: {project} prjconf: true"))
        }
        MetaBlameTarget::Attribute { target, attribute } => (
            "attribute",
            match attribute {
                Some(attribute) => {
                    format!("{} attribute: {attribute}", attribute_header(target))
                }
                None => format!("{} attributes: true", attribute_header(target)),
            },
        ),
    };
    let payload = json!({
        "backend": "obs",
        "target": kind,
        "links": blame.links.iter().map(|(index, name)| json!({
            "index": index,
            "name": name,
        })).collect::<Vec<_>>(),
        "lines": blame.lines.iter().map(|line| json!({
            "rev": line.rev,
            "link": line.link,
            "user": line.user,
            "when": line.when,
            "line": line.line,
            "content": line.content,
        })).collect::<Vec<_>>(),
    });
    let mut lines = vec![header];
    for (index, name) in &blame.links {
        lines.push(format!("{index}: {name}"));
    }
    for line in &blame.lines {
        let rev = match &line.link {
            Some(link) => format!("{link}:{}", line.rev),
            None => line.rev.to_string(),
        };
        lines.push(format!(
            "{rev} ({} {} {}) {}",
            line.user, line.when, line.line, line.content
        ));
    }
    (payload, lines.join("\n"))
}

/// The target of a `meta set` call: `--project` (with `--package`
/// for a package) or `--repo`. Routing only — the `--repo` value
/// stays raw here and parses inside the Gitea arm, after the
/// Gitea client resolves. Neither target flag is an input error
/// naming both; both together is refused by clap.
#[derive(Debug)]
enum SetMetaRoute {
    ObsProject { project: String },
    ObsPackage { project: String, package: String },
    GiteaRepo { repo: String },
}

impl SetMetaRoute {
    /// The OBS target for the OBS arms. The Gitea arm never calls
    /// this: it builds its own target after parsing `--repo`.
    fn obs_target(&self) -> MetaTarget {
        match self {
            SetMetaRoute::ObsProject { project } => MetaTarget::ObsProject {
                project: project.clone(),
            },
            SetMetaRoute::ObsPackage { project, package } => MetaTarget::ObsPackage {
                project: project.clone(),
                package: package.clone(),
            },
            SetMetaRoute::GiteaRepo { .. } => {
                unreachable!("the Gitea arm builds its own target after parsing --repo")
            }
        }
    }
}

fn set_meta_route(args: &SetMetaArgs) -> Result<SetMetaRoute, GeectlError> {
    if let Some(project) = &args.project {
        return Ok(match &args.package {
            Some(package) => SetMetaRoute::ObsPackage {
                project: project.clone(),
                package: package.clone(),
            },
            None => SetMetaRoute::ObsProject {
                project: project.clone(),
            },
        });
    }
    if let Some(repo) = &args.repo {
        return Ok(SetMetaRoute::GiteaRepo { repo: repo.clone() });
    }
    Err(GeectlError::new(
        ErrorKind::InvalidInput,
        "meta set needs --project or --repo",
    ))
}

/// The `meta set` result: the payload carries the backend, the
/// target, and the resulting description and URL; the text states
/// the write, or in dry-run the skip when the plan is a pure skip,
/// else the planned write. The OBS package arm records a devel-guard
/// bypass in the payload and the result line; the project and Gitea
/// arms ignore the bypass.
fn meta_set_result(
    set: &SetMeta,
    fields: &[String],
    bypass: DevelGuardBypass,
    dry_run: bool,
    plan: Option<Vec<String>>,
) -> (Value, String) {
    // The bypass applies only to the OBS package arm: the project
    // and Gitea arms carry no devel mapping, so they ignore it.
    let suffix = match &set.target {
        MetaTarget::ObsPackage { .. } => plan_bypass_suffix(bypass),
        _ => String::new(),
    };
    let result_line = if dry_run {
        if let Some(skip) = dry_run_skip_result_line(&plan) {
            skip
        } else {
            format!(
                "dry-run: would set meta of {} ({}){suffix}",
                set.target.describe(),
                fields.join("; ")
            )
        }
    } else {
        format!(
            "set meta of {} ({}){suffix}",
            set.target.describe(),
            fields.join("; ")
        )
    };
    // The URL is sanitized at the render boundary: validation
    // refuses a new credentialed URL, but the merged meta can still
    // carry one the server stored before that refusal — an unchanged
    // value is never re-validated — so the report redacts it instead
    // of echoing the stored credential.
    let payload = match &set.target {
        MetaTarget::ObsProject { project } => json!({
            "backend": set.backend.as_str(),
            "project": project,
            "description": set.description,
            "url": set.url.as_deref().map(crate::url::sanitize_url_for_error),
            "fields": fields,
        }),
        MetaTarget::ObsPackage { project, package } => json!({
            "backend": set.backend.as_str(),
            "project": project,
            "package": package,
            "description": set.description,
            "url": set.url.as_deref().map(crate::url::sanitize_url_for_error),
            "fields": fields,
            "bypass_devel_guard": bypass.bypasses(),
        }),
        MetaTarget::GiteaRepo { owner, repo } => json!({
            "backend": set.backend.as_str(),
            "owner": owner,
            "repo": repo,
            "description": set.description,
            "url": set.url.as_deref().map(crate::url::sanitize_url_for_error),
            "fields": fields,
        }),
    };
    mutation_result(
        payload,
        meta_header(&set.target),
        result_line,
        dry_run,
        plan,
    )
}

/// The coordinate header for a target (design rule 1).
fn meta_header(target: &MetaTarget) -> String {
    match target {
        MetaTarget::ObsProject { project } => format!("project: {project}"),
        MetaTarget::ObsPackage { project, package } => {
            format!("project: {project} package: {package}")
        }
        MetaTarget::GiteaRepo { owner, repo } => format!("owner: {owner} repo: {repo}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// A minimal CLI parser holding the `meta` command, for parse
    /// tests: the group parses exactly as the binary parses it.
    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(subcommand)]
        command: MetaCommand,
    }

    fn parse(args: &[&str]) -> MetaCommand {
        TestCli::try_parse_from(std::iter::once("geectl").chain(args.iter().copied()))
            .unwrap()
            .command
    }

    fn parse_err(args: &[&str]) -> clap::Error {
        TestCli::try_parse_from(std::iter::once("geectl").chain(args.iter().copied())).unwrap_err()
    }

    #[test]
    fn meta_set_parses_project_and_package_targets() {
        let MetaCommand::Set(args) = parse(&[
            "set",
            "--project",
            "home:scarabeus_iv",
            "--description",
            "New description",
        ]) else {
            panic!("meta set parses")
        };
        assert_eq!(args.project.as_deref(), Some("home:scarabeus_iv"));
        assert_eq!(args.package, None);
        let MetaCommand::Set(args) = parse(&[
            "set",
            "--project",
            "home:scarabeus_iv",
            "--package",
            "foo",
            "--url",
            "https://example.com/foo",
        ]) else {
            panic!("meta set parses")
        };
        assert_eq!(args.package.as_deref(), Some("foo"));
        assert_eq!(args.url.as_deref(), Some("https://example.com/foo"));
        assert!(!args.force);
        let MetaCommand::Set(args) = parse(&[
            "set",
            "--project",
            "home:scarabeus_iv",
            "--package",
            "foo",
            "--description",
            "New description",
            "--force",
        ]) else {
            panic!("meta set parses")
        };
        assert!(args.force);
    }

    #[test]
    fn meta_set_parses_repo_target() {
        let MetaCommand::Set(args) = parse(&[
            "set",
            "--repo",
            "pool/systemd",
            "--description",
            "New description",
            "--url",
            "https://example.com/systemd",
        ]) else {
            panic!("meta set parses")
        };
        assert_eq!(args.repo.as_deref(), Some("pool/systemd"));
        assert_eq!(args.project, None);
    }

    #[test]
    fn meta_set_parses_clear_flags() {
        let MetaCommand::Set(args) = parse(&[
            "set",
            "--project",
            "home:scarabeus_iv",
            "--clear",
            "description",
            "--clear",
            "url",
        ]) else {
            panic!("meta set parses")
        };
        assert_eq!(args.clear, vec![ClearField::Description, ClearField::Url]);
        assert_eq!(args.description, None);
    }

    #[test]
    fn meta_set_refuses_an_unknown_clear_field() {
        let err = parse_err(&["set", "--project", "home:scarabeus_iv", "--clear", "title"]);
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidValue);
    }

    #[test]
    fn meta_set_refuses_project_with_repo() {
        let err = parse_err(&[
            "set",
            "--project",
            "home:scarabeus_iv",
            "--repo",
            "pool/systemd",
            "--description",
            "New description",
        ]);
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn meta_set_refuses_package_without_project() {
        let err = parse_err(&[
            "set",
            "--package",
            "foo",
            "--description",
            "New description",
        ]);
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn meta_set_parses_from_file() {
        let MetaCommand::Set(args) = parse(&[
            "set",
            "--project",
            "home:scarabeus_iv",
            "--from-file",
            "meta.json",
        ]) else {
            panic!("meta set parses")
        };
        assert_eq!(
            args.from_file.as_deref(),
            Some(std::path::Path::new("meta.json"))
        );
        assert_eq!(args.description, None);
        assert_eq!(args.url, None);
    }

    #[test]
    fn meta_set_from_file_conflicts_with_description() {
        let err = parse_err(&[
            "set",
            "--project",
            "home:scarabeus_iv",
            "--from-file",
            "meta.json",
            "--description",
            "New description",
        ]);
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn meta_set_from_file_conflicts_with_url() {
        let err = parse_err(&[
            "set",
            "--project",
            "home:scarabeus_iv",
            "--from-file",
            "meta.json",
            "--url",
            "https://example.com",
        ]);
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn meta_set_from_file_conflicts_with_clear() {
        let err = parse_err(&[
            "set",
            "--project",
            "home:scarabeus_iv",
            "--from-file",
            "meta.json",
            "--clear",
            "description",
        ]);
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn set_meta_route_needs_a_target_flag() {
        let args = SetMetaArgs {
            project: None,
            package: None,
            repo: None,
            description: Some("New description".to_string()),
            url: None,
            clear: vec![],
            from_file: None,
            force: false,
        };
        let err = set_meta_route(&args).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("meta set needs --project or --repo")
        );
    }

    #[test]
    fn set_meta_route_keeps_a_malformed_repo_raw() {
        // The route only decides the arm: the --repo value parses
        // inside the Gitea arm, after the client resolves, so a
        // malformed value is not refused here.
        let args = SetMetaArgs {
            project: None,
            package: None,
            repo: Some("pool".to_string()),
            description: Some("New description".to_string()),
            url: None,
            clear: vec![],
            from_file: None,
            force: false,
        };
        match set_meta_route(&args).unwrap() {
            SetMetaRoute::GiteaRepo { repo } => assert_eq!(repo, "pool"),
            _ => panic!("wrong route"),
        }
    }

    fn sample_set(target: MetaTarget, description: Option<&str>, url: Option<&str>) -> SetMeta {
        SetMeta {
            backend: target.backend(),
            target,
            description: description.map(str::to_string),
            url: url.map(str::to_string),
        }
    }

    #[test]
    fn meta_set_result_sanitizes_a_stored_credentialed_url() {
        // Validation refuses a new credentialed --url, but the merged
        // meta can still carry one the server stored before that
        // refusal (an unchanged value is never re-validated): the
        // result redacts it at the render boundary instead of
        // echoing the stored credential. The fields name the flag
        // that changed — here only the description — so no
        // credential reaches the text line either.
        let set = sample_set(
            MetaTarget::ObsProject {
                project: "home:alice".to_string(),
            },
            Some("New description"),
            Some("https://user:MARKER@example.com/foo"),
        );
        let (payload, text) = meta_set_result(
            &set,
            &["description: New description".to_string()],
            DevelGuardBypass::from_flag(false),
            false,
            None,
        );
        assert!(!payload.to_string().contains("MARKER"), "{payload}");
        assert_eq!(payload["url"], "https://example.com/foo");
        assert!(!text.contains("MARKER"), "{text}");
    }

    #[test]
    fn meta_set_result_sanitizes_a_reasserted_credentialed_url_in_fields() {
        // The F1 defect on this path: a re-asserted stored
        // credentialed --url is allowed (unchanged values are never
        // re-validated), so the field list — which renders into the
        // text line and the payload's fields — must redact it.
        let fields = MetaFields {
            url: Some("https://user:MARKER@example.com/foo".to_string()),
            ..Default::default()
        }
        .field_list();
        let set = sample_set(
            MetaTarget::ObsProject {
                project: "home:alice".to_string(),
            },
            Some("New description"),
            Some("https://user:MARKER@example.com/foo"),
        );
        let (payload, text) = meta_set_result(
            &set,
            &fields,
            DevelGuardBypass::from_flag(false),
            false,
            None,
        );
        assert!(!payload.to_string().contains("MARKER"), "{payload}");
        assert_eq!(payload["fields"][0], "url: https://example.com/foo");
        assert!(!text.contains("MARKER"), "{text}");
        assert!(text.contains("url: https://example.com/foo"));
    }

    #[test]
    fn meta_set_result_carries_target_and_fields_in_both_formats() {
        let set = sample_set(
            MetaTarget::ObsProject {
                project: "home:scarabeus_iv".to_string(),
            },
            Some("New description"),
            None,
        );
        let fields = vec!["description: New description".to_string()];
        let (payload, text) = meta_set_result(&set, &fields, DevelGuardBypass::Enforce, true, None);
        assert_eq!(payload["backend"], "obs");
        assert_eq!(payload["project"], "home:scarabeus_iv");
        assert_eq!(payload["description"], "New description");
        assert_eq!(payload["dry_run"], true);
        assert!(text.contains("project: home:scarabeus_iv"));
        assert!(text.contains("dry_run: true"));
        assert!(text.contains(
            "dry-run: would set meta of project home:scarabeus_iv (description: New description)"
        ));
        let (payload, live_text) =
            meta_set_result(&set, &fields, DevelGuardBypass::Enforce, false, None);
        assert_eq!(payload["dry_run"], false);
        assert!(
            live_text
                .contains("set meta of project home:scarabeus_iv (description: New description)")
        );
    }

    #[test]
    fn meta_set_result_names_the_skip_when_the_plan_is_a_pure_skip() {
        let set = sample_set(
            MetaTarget::ObsProject {
                project: "home:scarabeus_iv".to_string(),
            },
            Some("New description"),
            None,
        );
        let fields = vec!["description: New description".to_string()];
        let plan = Some(vec![
            "[dry-run] would skip: project meta of home:scarabeus_iv already matches".to_string(),
        ]);
        let (_, text) = meta_set_result(&set, &fields, DevelGuardBypass::Enforce, true, plan);
        assert!(
            text.contains("dry-run: would skip: project meta of home:scarabeus_iv already matches"),
            "text: {text}"
        );
        assert!(!text.contains("would set meta of"), "text: {text}");
    }

    #[test]
    fn meta_set_result_carries_gitea_target_and_plan() {
        let set = sample_set(
            MetaTarget::GiteaRepo {
                owner: "pool".to_string(),
                repo: "systemd".to_string(),
            },
            Some("New description"),
            Some("https://example.com/systemd"),
        );
        let fields = vec![
            "description: New description".to_string(),
            "url: https://example.com/systemd".to_string(),
        ];
        let (payload, text) = meta_set_result(
            &set,
            &fields,
            DevelGuardBypass::Enforce,
            true,
            Some(vec![
                "[dry-run] would: edit repository pool/systemd".to_string(),
            ]),
        );
        assert_eq!(payload["backend"], "gitea");
        assert_eq!(payload["owner"], "pool");
        assert_eq!(payload["repo"], "systemd");
        assert_eq!(payload["url"], "https://example.com/systemd");
        assert_eq!(
            payload["plan"],
            json!(["[dry-run] would: edit repository pool/systemd"])
        );
        assert!(text.contains("owner: pool repo: systemd"));
        assert!(text.contains(
            "dry-run: would set meta of repo pool/systemd (description: New description; url: https://example.com/systemd)"
        ));
        assert!(text.contains("[dry-run] would: edit repository pool/systemd"));
    }

    #[test]
    fn meta_set_result_names_the_bypass_on_the_package_arm_only() {
        let package = sample_set(
            MetaTarget::ObsPackage {
                project: "home:scarabeus_iv".to_string(),
                package: "foo".to_string(),
            },
            None,
            Some("https://example.com/foo"),
        );
        let fields = vec!["url: https://example.com/foo".to_string()];
        let (payload, text) = meta_set_result(
            &package,
            &fields,
            DevelGuardBypass::from_flag(true),
            false,
            None,
        );
        assert_eq!(payload["bypass_devel_guard"], true);
        assert!(text.contains(
            "set meta of package home:scarabeus_iv/foo (url: https://example.com/foo) (bypass-devel-guard)"
        ));
        let (payload, dry_text) = meta_set_result(
            &package,
            &fields,
            DevelGuardBypass::from_flag(true),
            true,
            None,
        );
        assert_eq!(payload["bypass_devel_guard"], true);
        assert!(dry_text.contains(
            "dry-run: would set meta of package home:scarabeus_iv/foo (url: https://example.com/foo) (bypass-devel-guard)"
        ));
        // A pure skip names no bypass: no write happens.
        let plan = Some(vec![
            "[dry-run] would skip: package meta of home:scarabeus_iv/foo already matches"
                .to_string(),
        ]);
        let (_, skip_text) = meta_set_result(
            &package,
            &fields,
            DevelGuardBypass::from_flag(true),
            true,
            plan,
        );
        assert!(!skip_text.contains("(bypass-devel-guard)"));
        // The project arm ignores the bypass: no key, no suffix.
        let project = sample_set(
            MetaTarget::ObsProject {
                project: "home:scarabeus_iv".to_string(),
            },
            Some("New description"),
            None,
        );
        let project_fields = vec!["description: New description".to_string()];
        let (payload, text) = meta_set_result(
            &project,
            &project_fields,
            DevelGuardBypass::from_flag(true),
            false,
            None,
        );
        assert!(payload.get("bypass_devel_guard").is_none());
        assert!(!text.contains("(bypass-devel-guard)"));
    }

    #[test]
    fn meta_set_result_carries_package_target() {
        let set = sample_set(
            MetaTarget::ObsPackage {
                project: "home:scarabeus_iv".to_string(),
                package: "foo".to_string(),
            },
            None,
            Some("https://example.com/foo"),
        );
        let fields = vec!["url: https://example.com/foo".to_string()];
        let (payload, text) =
            meta_set_result(&set, &fields, DevelGuardBypass::Enforce, false, None);
        assert_eq!(payload["project"], "home:scarabeus_iv");
        assert_eq!(payload["package"], "foo");
        assert_eq!(payload["bypass_devel_guard"], false);
        assert!(!text.contains("(bypass-devel-guard)"));
        assert!(text.contains("project: home:scarabeus_iv package: foo"));
        assert!(
            text.contains(
                "set meta of package home:scarabeus_iv/foo (url: https://example.com/foo)"
            )
        );
    }

    #[test]
    fn meta_attribute_leaves_parse() {
        let MetaCommand::AttributeShow(args) = parse(&[
            "attribute-show",
            "--project",
            "devel:example",
            "--package",
            "foo",
            "--attribute",
            "OBS:Maintained",
            "--with-defaults",
            "--with-project",
        ]) else {
            panic!("attribute-show parses")
        };
        assert_eq!(args.target.project, "devel:example");
        assert_eq!(args.target.package.as_deref(), Some("foo"));
        assert!(args.with_defaults && args.with_project);
        let MetaCommand::AttributeSet(args) = parse(&[
            "attribute-set",
            "--project",
            "devel:example",
            "--attribute",
            "OBS:QualityCategory",
            "--value",
            "Development",
            "--value",
            "Stable",
        ]) else {
            panic!("attribute-set parses")
        };
        assert_eq!(args.values, vec!["Development", "Stable"]);
        let err = parse_err(&[
            "attribute-add",
            "--project",
            "devel:example",
            "--attribute",
            "OBS:Maintained",
        ]);
        assert_eq!(err.kind(), clap::error::ErrorKind::MissingRequiredArgument);
        let MetaCommand::AttributeDelete(args) = parse(&[
            "attribute-delete",
            "--project",
            "devel:example",
            "--attribute",
            "OBS:Maintained",
        ]) else {
            panic!("attribute-delete parses")
        };
        assert_eq!(args.attribute, "OBS:Maintained");
    }

    #[test]
    fn meta_pattern_user_group_leaves_parse() {
        let MetaCommand::PatternList(args) = parse(&["pattern-list", "--project", "devel:example"])
        else {
            panic!("pattern-list parses")
        };
        assert_eq!(args.project, "devel:example");
        let MetaCommand::PatternSet(args) = parse(&[
            "pattern-set",
            "--project",
            "devel:example",
            "--pattern",
            "alpha",
            "--from-file",
            "alpha.xml",
        ]) else {
            panic!("pattern-set parses")
        };
        assert_eq!(args.pattern, "alpha");
        let MetaCommand::UserSet(args) = parse(&[
            "user-set",
            "alice",
            "--realname",
            "Alice B",
            "--watch-project",
            "devel:example",
        ]) else {
            panic!("user-set parses")
        };
        assert_eq!(args.login, "alice");
        assert_eq!(args.watch_projects, vec!["devel:example"]);
        let MetaCommand::GroupSet(args) = parse(&[
            "group-set",
            "editors",
            "--add-member",
            "carol",
            "--remove-maintainer",
            "bob",
        ]) else {
            panic!("group-set parses")
        };
        assert_eq!(args.add_members, vec!["carol"]);
        assert_eq!(args.remove_maintainers, vec!["bob"]);
    }

    #[test]
    fn meta_blame_parses_each_target_and_refuses_mixes() {
        let MetaCommand::Blame(args) = parse(&["blame", "--project", "devel:example"]) else {
            panic!("blame parses")
        };
        assert!(matches!(
            blame_target(&args).unwrap(),
            MetaBlameTarget::Project { .. }
        ));
        let MetaCommand::Blame(args) = parse(&[
            "blame",
            "--project",
            "devel:example",
            "--package",
            "foo",
            "--attributes",
        ]) else {
            panic!("attribute blame parses")
        };
        assert!(matches!(
            blame_target(&args).unwrap(),
            MetaBlameTarget::Attribute { .. }
        ));
        let err = parse_err(&[
            "blame",
            "--project",
            "devel:example",
            "--prjconf",
            "--package",
            "foo",
        ]);
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
        let MetaCommand::Blame(args) = parse(&[
            "blame",
            "--project",
            "devel:example",
            "--package",
            "foo",
            "--subpackage",
            "foo-sub",
        ]) else {
            panic!("subpackage blame parses")
        };
        assert!(blame_target(&args).is_err());
    }
}
