//! `meta` — the unified meta-write command group: set the meta of
//! an OBS project, an OBS package, or a Gitea repository as one
//! operation.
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
use crate::obs::{DevelGuardBypass, DryRun};
use crate::output::CommandOutput;
use crate::plan::{dry_run_skip_result_line, mutation_result, plan_bypass_suffix};
use clap::{Args, Subcommand};
use serde_json::json;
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

/// Run a `meta` command, returning the JSON payload and its text
/// rendering.
pub fn run_meta(
    command: MetaCommand,
    debug: &Debug,
    live: bool,
    instance: Option<&str>,
) -> Result<CommandOutput, GeectlError> {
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
    }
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
) -> CommandOutput {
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
        ]);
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
        ]);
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
        ]);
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
        ]);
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
        ]);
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
        ]);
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
        let CommandOutput { payload, text, .. } = meta_set_result(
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
        let CommandOutput { payload, text, .. } = meta_set_result(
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
        let CommandOutput { payload, text, .. } =
            meta_set_result(&set, &fields, DevelGuardBypass::Enforce, true, None);
        assert_eq!(payload["backend"], "obs");
        assert_eq!(payload["project"], "home:scarabeus_iv");
        assert_eq!(payload["description"], "New description");
        assert_eq!(payload["dry_run"], true);
        assert!(text.contains("project: home:scarabeus_iv"));
        assert!(text.contains("dry_run: true"));
        assert!(text.contains(
            "dry-run: would set meta of project home:scarabeus_iv (description: New description)"
        ));
        let CommandOutput {
            payload,
            text: live_text,
            ..
        } = meta_set_result(&set, &fields, DevelGuardBypass::Enforce, false, None);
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
        let CommandOutput { text, .. } =
            meta_set_result(&set, &fields, DevelGuardBypass::Enforce, true, plan);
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
        let CommandOutput { payload, text, .. } = meta_set_result(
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
        let CommandOutput { payload, text, .. } = meta_set_result(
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
        let CommandOutput {
            payload,
            text: dry_text,
            ..
        } = meta_set_result(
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
        let CommandOutput {
            text: skip_text, ..
        } = meta_set_result(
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
        let CommandOutput { payload, text, .. } = meta_set_result(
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
        let CommandOutput { payload, text, .. } =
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
}
