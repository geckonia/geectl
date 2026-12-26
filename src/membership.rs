//! Memberships by person: the OBS projects and packages and the
//! Gitea repositories naming a login, each with the login's roles
//! — one unified list.
//!
//! The OBS search endpoints ([`ObsClient::search_projects_by_person`]
//! and [`ObsClient::search_packages_by_person`]) name the matches
//! but carry no roles: the role lives only in each item's meta, so
//! the list reads the meta of every match and keeps the login's
//! roles from it. The two searches run first, then the meta reads,
//! so a login with no matches costs two requests and nothing more.
//! The search matches direct `<person>` entries only, so the
//! login's groups are resolved first — one per-login group-list
//! read (`GET /group?login=...`) — and the searches
//! match the person or any of those groups, so a login who holds a
//! role only through a group still appears. The meta's group
//! entries resolve through the same group set: a group the login
//! belongs to contributes its role, deduplicated with the direct
//! roles.
//!
//! The Gitea arm lists the login's own repositories (role
//! `owner`) and the repositories of the org teams the login
//! belongs to (the team's repo grant: `admin`, `write`, or
//! `read`). Direct collaborator access on a repository outside
//! any team is not enumerable through the Gitea API, so those
//! repositories are not listed — the arm names its scope instead
//! of pretending otherwise. The same holds for a login other than
//! the caller's own: Gitea shows only that login's public
//! repositories and public org memberships, so private access the
//! caller cannot see is omitted, not reported as skipped.
//!
//! A meta read that 404s means the item is missing for this
//! caller — deleted, or hidden from this caller (OBS answers 404
//! for access-hidden items too) — so that row is skipped, not
//! failed: the skip is reported, in the answer's `skipped_items`
//! and one `skipped: <reference>: <error>` stderr line each, like
//! the pull-request search reports its skipped read-backs. Any
//! other meta failure fails the whole list, like the searches do
//! — an unexpected response is an error, never a silently partial
//! list. A team or org that vanishes or refuses the caller
//! mid-list is skipped the same way, with its reference.
//!
//! Ordering is projects first, then packages, then repositories,
//! each group sorted by name (packages by project, then name;
//! repositories by full name): the search order is the server's
//! and not stable, so the list sorts for a deterministic record.
//! Roles keep meta document order, deduplicated.
//!
//! Filters: `--role` keeps rows where any of the login's roles
//! matches any requested role, case-insensitively (a caller
//! filtering to maintainer-only gets exactly that); `--kind`
//! keeps one kind; `--backend` scopes the arms. A row whose meta
//! no longer names the login keeps its empty roles and stays in
//! the unfiltered list — the search matched it — and drops out
//! under any role filter. The login itself matches exactly and
//! case-sensitively on both backends: the OBS search is an exact
//! XPath match and Gitea logins are exact.
//!
//! The need driving this list is OBS: freshcrab #119 needs the
//! projects where the authenticated user is a project-level
//! maintainer, which the role-less search cannot answer. The
//! Gitea arm answers the same question for repositories.
//!
//! OBS rows carry the meta already read for role resolution
//! ([`Membership::meta`]), so a consumer needing the full meta
//! does not read it a second time.

use crate::auth::OBS_CREDENTIALS_HINT;
use crate::backend::Arm;
use crate::error::{ErrorKind, GeectlError};
use crate::gitea::{GiteaAccessMode, GiteaClient, GiteaRepository, GiteaTeam};
use crate::obs::{
    ObsClient, PackageMatch, PackageMeta, ProjectMatch, ProjectMeta, validate_equality_search_term,
};
use crate::person::PersonBackend;
use crate::pull_request::SkippedItem;
use std::collections::HashMap;
use std::str::FromStr;

/// Which kind of item a membership row names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MembershipKind {
    /// An OBS project.
    Project,
    /// An OBS package, in a project.
    Package,
    /// A Gitea repository, named by its full name.
    Repository,
}

impl MembershipKind {
    /// The lowercase spelling of this kind, as it appears in JSON
    /// and in `--kind` filters.
    pub fn as_str(&self) -> &'static str {
        match self {
            MembershipKind::Project => "project",
            MembershipKind::Package => "package",
            MembershipKind::Repository => "repository",
        }
    }

    /// The backend a row of this kind comes from, as it appears
    /// in JSON and text: OBS for projects and packages, Gitea
    /// for repositories.
    pub fn source(&self) -> &'static str {
        match self {
            MembershipKind::Project | MembershipKind::Package => Arm::Obs.as_str(),
            MembershipKind::Repository => Arm::Gitea.as_str(),
        }
    }
}

impl FromStr for MembershipKind {
    type Err = GeectlError;

    /// Parse the lowercase spelling (`project`, `package`,
    /// `repository`). Anything else is an invalid input naming
    /// the kind.
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input {
            "project" => Ok(MembershipKind::Project),
            "package" => Ok(MembershipKind::Package),
            "repository" => Ok(MembershipKind::Repository),
            _ => Err(crate::backend::unknown_value("membership kind", input)),
        }
    }
}

/// One membership row: an OBS project or package, or a Gitea
/// repository, naming the login, with the login's roles on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    /// Whether the row names a project, a package, or a
    /// repository.
    pub kind: MembershipKind,
    /// The project name, the package name, or the repository's
    /// full name (`owner/name`).
    pub name: String,
    /// The project the package lives in; `None` for projects
    /// and repositories.
    pub project: Option<String>,
    /// The login's roles on the item, in meta document order,
    /// deduplicated; empty when the meta no longer names the login.
    pub roles: Vec<String>,
    /// Title, when the match carries one.
    pub title: Option<String>,
    /// The meta read for role resolution: the project meta for
    /// a project row, the package meta for a package row, and
    /// `None` for a repository row, which reads no meta.
    pub meta: Option<MembershipMeta>,
}

/// The meta an OBS membership row carries: the document the
/// list already read to resolve the login's roles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MembershipMeta {
    /// A project row's project meta.
    Project(ProjectMeta),
    /// A package row's package meta.
    Package(PackageMeta),
}

/// A memberships query: the login and the filters on its rows.
#[derive(Debug, Clone, Default)]
pub struct MembershipsByPerson {
    /// The login to list memberships for.
    pub login: String,
    /// Keep only rows where the login holds one of these roles;
    /// empty means no role filter. Matching is case-insensitive.
    pub roles: Vec<String>,
    /// Keep only this kind; `None` means all kinds.
    pub kind: Option<MembershipKind>,
    /// Only list this backend; `None` means both arms. A kind
    /// that lives on the other backend cannot be listed with it.
    pub backend: Option<PersonBackend>,
}

impl MembershipsByPerson {
    /// Check the query after the gate, before any read runs: an
    /// empty login fails as invalid input once credentials
    /// resolve, and so does an empty role. A quote in the login
    /// is not
    /// refused here — the OBS search refuses it (its XPath literal
    /// cannot hold one) — so the error names the arm that refused
    /// it.
    pub fn validate(&self) -> Result<(), GeectlError> {
        if self.login.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "memberships login must not be empty",
            ));
        }
        if self.roles.iter().any(|role| role.is_empty()) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "memberships role must not be empty",
            ));
        }
        match (self.backend, self.kind) {
            (Some(PersonBackend::Obs), Some(MembershipKind::Repository)) => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "kind 'repository' needs the Gitea backend: --backend obs lists OBS projects and packages only",
                ));
            }
            (Some(PersonBackend::Gitea), Some(kind)) if kind != MembershipKind::Repository => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "kind '{}' needs the OBS backend: --backend gitea lists Gitea repositories only",
                        kind.as_str()
                    ),
                ));
            }
            _ => {}
        }
        Ok(())
    }
}

/// One list item skipped on a failed read-back: the same shape
/// as the pull-request search's skipped items — the reference is
/// an OBS project name, an OBS `project/package`, or a Gitea team
/// or org reference, not a pull-request handle.
pub type SkippedMembership = SkippedItem<String>;

/// The result of a memberships list: the rows, the items skipped
/// on failed read-backs, and how many rows matched before the
/// role filter ran — the role filter can empty the list while
/// rows matched, and the empty-case text says so instead of
/// claiming nothing names the login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipsList {
    /// The membership rows, sorted projects first.
    pub rows: Vec<Membership>,
    /// The items skipped on failed read-backs, in list order.
    pub skipped_items: Vec<SkippedMembership>,
    /// Rows matched before the role filter ran.
    pub matched: usize,
}

/// The uniform memberships client: one interface over the OBS and
/// Gitea clients. An arm is `None` when its credentials are not
/// configured, and a list with no arm at all fails closed naming
/// the missing credentials — the same arm rule as the person
/// search.
pub struct MembershipClient<'a> {
    obs: Option<&'a ObsClient<'a>>,
    gitea: Option<&'a GiteaClient<'a>>,
}

impl<'a> MembershipClient<'a> {
    /// Build the uniform client from the OBS and Gitea clients.
    /// Either arm may be `None` when its credentials are not
    /// configured.
    pub fn new(obs: Option<&'a ObsClient<'a>>, gitea: Option<&'a GiteaClient<'a>>) -> Self {
        MembershipClient { obs, gitea }
    }

    /// List the login's memberships: the OBS projects then the OBS
    /// packages naming it, each with its roles, then the Gitea
    /// repositories — filtered by the query and sorted
    /// projects-first by name. A backend scopes the list to that
    /// arm; the other arm never runs. An arm without credentials
    /// is skipped; only a list with no arm at all fails closed.
    pub fn list(&self, query: &MembershipsByPerson) -> Result<MembershipsList, GeectlError> {
        query.validate()?;
        let mut rows: Vec<Membership> = Vec::new();
        let mut skipped_items: Vec<SkippedMembership> = Vec::new();
        let mut ran = false;
        if (query.backend.is_none() || query.backend == Some(PersonBackend::Obs))
            && (query.kind.is_none()
                || query.kind == Some(MembershipKind::Project)
                || query.kind == Some(MembershipKind::Package))
            && let Some(obs) = self.obs
        {
            ran = true;
            self.list_obs(obs, query, &mut rows, &mut skipped_items)?;
        }
        if (query.backend.is_none() || query.backend == Some(PersonBackend::Gitea))
            && (query.kind.is_none() || query.kind == Some(MembershipKind::Repository))
            && let Some(gitea) = self.gitea
        {
            ran = true;
            self.list_gitea(gitea, query, &mut rows, &mut skipped_items)?;
        }
        if !ran {
            // No arm ran: the list had nothing to read from. The
            // arm in scope names the missing credentials: the
            // backend when one is set, else the kind's arm.
            return Err(match (query.backend, query.kind) {
                (Some(PersonBackend::Gitea), _) | (None, Some(MembershipKind::Repository)) => {
                    missing_gitea_arm()
                }
                _ => missing_obs_arm(),
            });
        }
        // The key is cached per row: `sort_name` clones twice
        // per key, and `sort_by_key` recomputes it on every
        // comparison.
        rows.sort_by_cached_key(|a| (a.kind_rank(), a.sort_name()));
        let matched = rows.len();
        if !query.roles.is_empty() {
            let wanted: Vec<String> = query.roles.iter().map(|role| role.to_lowercase()).collect();
            rows.retain(|row| {
                row.roles
                    .iter()
                    .any(|role| wanted.contains(&role.to_lowercase()))
            });
        }
        Ok(MembershipsList {
            rows,
            skipped_items,
            matched,
        })
    }

    /// The OBS arm: resolve the login's groups, search the
    /// projects and packages naming the login directly or through
    /// those groups, and read each match's meta for its roles.
    fn list_obs(
        &self,
        obs: &ObsClient,
        query: &MembershipsByPerson,
        rows: &mut Vec<Membership>,
        skipped: &mut Vec<SkippedMembership>,
    ) -> Result<(), GeectlError> {
        // The login is checked non-empty before any group
        // discovery: an empty login fails here, instead of burning
        // the group-directory reads and letting their failure mask
        // the invalid input. A quote in the login is fine: the
        // person searches render it through xpath_string_literal.
        validate_equality_search_term(&query.login)?;
        let member_groups = groups_for_user(obs, &query.login)?;
        if query.kind.is_none() || query.kind == Some(MembershipKind::Project) {
            for match_ in obs.search_projects_by_person_or_groups(&query.login, &member_groups)? {
                self.project_row(obs, &query.login, &member_groups, &match_, rows, skipped)?;
            }
        }
        if query.kind.is_none() || query.kind == Some(MembershipKind::Package) {
            for match_ in obs.search_packages_by_person_or_groups(&query.login, &member_groups)? {
                self.package_row(obs, &query.login, &member_groups, &match_, rows, skipped)?;
            }
        }
        Ok(())
    }

    /// One project row: the meta read supplies the login's roles.
    /// A 404 means the project is missing for this caller —
    /// deleted or hidden — so there is no row, but the skip is
    /// recorded; any other failure fails the list.
    fn project_row(
        &self,
        obs: &ObsClient,
        login: &str,
        member_groups: &[String],
        match_: &ProjectMatch,
        rows: &mut Vec<Membership>,
        skipped: &mut Vec<SkippedMembership>,
    ) -> Result<(), GeectlError> {
        match obs.project_meta(&match_.name) {
            Ok(meta) => {
                let roles = roles_for(&meta.persons, &meta.groups, member_groups, login);
                rows.push(Membership {
                    kind: MembershipKind::Project,
                    name: match_.name.clone(),
                    project: None,
                    roles,
                    title: match_.title.clone(),
                    meta: Some(MembershipMeta::Project(meta)),
                });
                Ok(())
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                skipped.push(SkippedMembership {
                    reference: match_.name.clone(),
                    kind: ErrorKind::NotFound,
                    error: err.to_string(),
                });
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// One package row: the meta read supplies the login's roles.
    /// A 404 means the package is missing for this caller, so
    /// there is no row, but the skip is recorded; any other
    /// failure fails the list.
    fn package_row(
        &self,
        obs: &ObsClient,
        login: &str,
        member_groups: &[String],
        match_: &PackageMatch,
        rows: &mut Vec<Membership>,
        skipped: &mut Vec<SkippedMembership>,
    ) -> Result<(), GeectlError> {
        match obs.package_meta(&match_.project, &match_.name) {
            Ok(meta) => {
                let roles = roles_for(&meta.persons, &meta.groups, member_groups, login);
                rows.push(Membership {
                    kind: MembershipKind::Package,
                    name: match_.name.clone(),
                    project: Some(match_.project.clone()),
                    roles,
                    title: match_.title.clone(),
                    meta: Some(MembershipMeta::Package(meta)),
                });
                Ok(())
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                skipped.push(SkippedMembership {
                    reference: format!("{}/{}", match_.project, match_.name),
                    kind: ErrorKind::NotFound,
                    error: err.to_string(),
                });
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// The Gitea arm: the login's own repositories, then the
    /// repositories of the org teams the login belongs to.
    fn list_gitea(
        &self,
        gitea: &GiteaClient,
        query: &MembershipsByPerson,
        rows: &mut Vec<Membership>,
        skipped: &mut Vec<SkippedMembership>,
    ) -> Result<(), GeectlError> {
        // A lookup from lowercased repository name to its row,
        // built once: scanning the rows and lowercasing each name
        // on every repository is O(n^2) on the combined list.
        // Rows already present seed the lookup, so a repository
        // listed before this arm still merges.
        let mut seen: HashMap<String, usize> = rows
            .iter()
            .enumerate()
            .filter(|(_, row)| row.kind == MembershipKind::Repository)
            .map(|(index, row)| (row.name.to_lowercase(), index))
            .collect();
        match gitea.repo_list(Some(&query.login), None) {
            Ok(repos) => {
                for repo in repos {
                    self.push_repo_row(&repo, vec!["owner".to_string()], rows, &mut seen);
                }
            }
            // No such user: the arm lists nothing, like an OBS
            // search with no matches.
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let orgs = match gitea.orgs_for_user(&query.login) {
            Ok(orgs) => orgs,
            Err(err) if err.kind() == ErrorKind::NotFound => Vec::new(),
            // The org list refuses the caller: the owned repos
            // already listed still stand, and the skip is
            // recorded — the same treatment as a team list that
            // refuses the caller.
            Err(err) if err.kind() == ErrorKind::AuthFailed => {
                skipped.push(SkippedMembership {
                    reference: format!("gitea orgs for {}", query.login),
                    kind: err.kind(),
                    error: err.to_string(),
                });
                Vec::new()
            }
            Err(err) => return Err(err),
        };
        for org in orgs {
            self.list_gitea_org(gitea, query, &org.login, rows, &mut seen, skipped)?;
        }
        Ok(())
    }

    /// One org's teams: each team the login belongs to
    /// contributes its repositories with the team's repo grant.
    /// A team or org that vanishes mid-list is skipped and
    /// recorded; a team the caller cannot see (its list or its
    /// members answer 401/403) is skipped the same way, so the
    /// answer names what it did not read instead of failing a
    /// list the caller could partly answer. Any other failure
    /// fails the list.
    fn list_gitea_org(
        &self,
        gitea: &GiteaClient,
        query: &MembershipsByPerson,
        org: &str,
        rows: &mut Vec<Membership>,
        seen: &mut HashMap<String, usize>,
        skipped: &mut Vec<SkippedMembership>,
    ) -> Result<(), GeectlError> {
        let teams = match gitea.team_list(org) {
            Ok(teams) => teams,
            Err(err)
                if err.kind() == ErrorKind::NotFound || err.kind() == ErrorKind::AuthFailed =>
            {
                skipped.push(SkippedMembership {
                    reference: format!("gitea org {org}"),
                    kind: err.kind(),
                    error: err.to_string(),
                });
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        for team in teams {
            let Some(role) = team_role(&team) else {
                continue;
            };
            match gitea.team_member_get(team.id, &query.login) {
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) if err.kind() == ErrorKind::AuthFailed => {
                    skipped.push(SkippedMembership {
                        reference: format!("gitea team {} ({org})", team.id),
                        kind: err.kind(),
                        error: err.to_string(),
                    });
                    continue;
                }
                Err(err) => return Err(err),
            }
            match gitea.team_list_repos(team.id) {
                Ok(repos) => {
                    for repo in repos {
                        self.push_repo_row(&repo, vec![role.clone()], rows, seen);
                    }
                }
                Err(err)
                    if err.kind() == ErrorKind::NotFound || err.kind() == ErrorKind::AuthFailed =>
                {
                    skipped.push(SkippedMembership {
                        reference: format!("gitea team {} ({org})", team.id),
                        kind: err.kind(),
                        error: err.to_string(),
                    });
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    /// Add a repository row, merging into the row for the same
    /// repository when one already exists — a repository can be
    /// both owned and in a team, and its roles merge instead of
    /// listing the repository twice. `seen` maps a lowercased
    /// repository name to its row, so the merge is a lookup, not
    /// a scan: the caller owns the map across the owned and team
    /// lists, and it is seeded from rows already present.
    fn push_repo_row(
        &self,
        repo: &GiteaRepository,
        roles: Vec<String>,
        rows: &mut Vec<Membership>,
        seen: &mut HashMap<String, usize>,
    ) {
        let key = repo.full_name.to_lowercase();
        if let Some(&index) = seen.get(&key) {
            let existing = &mut rows[index];
            for role in roles {
                if !existing.roles.contains(&role) {
                    existing.roles.push(role);
                }
            }
        } else {
            seen.insert(key, rows.len());
            rows.push(Membership {
                kind: MembershipKind::Repository,
                name: repo.full_name.clone(),
                project: None,
                roles,
                title: repo.description.clone(),
                meta: None,
            });
        }
    }
}

/// The groups `login` belongs to, from the server's own
/// per-login group list (`GET /group?login=...`): one request,
/// where scanning the whole group directory and reading every
/// group's members costs one request per group on the instance.
fn groups_for_user(obs: &ObsClient, login: &str) -> Result<Vec<String>, GeectlError> {
    obs.groups_for_login(login)
}

/// The login's roles from a meta's persons and groups, in meta
/// document order, deduplicated: the same login can hold several
/// roles on one item, and each is reported once. A group entry
/// contributes its role when the login belongs to that group —
/// group-mediated roles are roles, not a footnote.
fn roles_for(
    persons: &[crate::obs::NamedRole],
    groups: &[crate::obs::NamedRole],
    member_groups: &[String],
    login: &str,
) -> Vec<String> {
    let mut roles = Vec::new();
    for person in persons {
        if person.name == login && !roles.contains(&person.role) {
            roles.push(person.role.clone());
        }
    }
    for group in groups {
        if member_groups.iter().any(|name| name == &group.name) && !roles.contains(&group.role) {
            roles.push(group.role.clone());
        }
    }
    roles
}

/// The repo grant a Gitea team carries, as a role: the per-unit
/// `repo.code` grant when the server names one, else the team's
/// top-level permission — the server reports `none` there for
/// read and write teams. `None` when the team grants no repo
/// access at all.
fn team_role(team: &GiteaTeam) -> Option<String> {
    let mode = team.units_map.get("repo.code").unwrap_or(&team.permission);
    match mode {
        GiteaAccessMode::None => None,
        other => Some(other.as_str().to_string()),
    }
}

impl Membership {
    /// The project meta this row carries, for a project row;
    /// `None` for package and repository rows.
    pub fn project_meta(&self) -> Option<&ProjectMeta> {
        match &self.meta {
            Some(MembershipMeta::Project(meta)) => Some(meta),
            _ => None,
        }
    }

    /// The package meta this row carries, for a package row;
    /// `None` for project and repository rows.
    pub fn package_meta(&self) -> Option<&PackageMeta> {
        match &self.meta {
            Some(MembershipMeta::Package(meta)) => Some(meta),
            _ => None,
        }
    }

    /// Sort rank: projects before packages before repositories.
    fn kind_rank(&self) -> u8 {
        match self.kind {
            MembershipKind::Project => 0,
            MembershipKind::Package => 1,
            MembershipKind::Repository => 2,
        }
    }

    /// Sort key within a kind: the name for projects, the
    /// project-then-name pair for packages, the full name for
    /// repositories.
    fn sort_name(&self) -> (String, String) {
        match &self.project {
            Some(project) => (project.clone(), self.name.clone()),
            None => (self.name.clone(), String::new()),
        }
    }
}

/// The missing-OBS-arm error: the list needs OBS credentials.
fn missing_obs_arm() -> GeectlError {
    GeectlError::new(
        ErrorKind::MissingCredentials,
        format!(
            "cannot list memberships for a person on OBS without OBS credentials {OBS_CREDENTIALS_HINT}"
        ),
    )
}

/// The missing-Gitea-arm error: the list needs a Gitea token.
fn missing_gitea_arm() -> GeectlError {
    GeectlError::new(
        ErrorKind::MissingCredentials,
        "cannot list memberships for a person on Gitea without a Gitea token (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE)",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Credentials;
    use crate::http::HttpClient;
    use crate::obs::test_support::{FakeHttp, basic_credentials};

    const PROJECT_SEARCH_FIXTURE: &str = "<collection matches=\"2\">\
        <project name=\"hardware\">\
        <title>Hardware</title><description>Hardware packages</description>\
        </project>\
        <project name=\"devel:languages:python\">\
        <title>Python</title><description>Python packages</description>\
        </project>\
        </collection>";

    const PACKAGE_SEARCH_FIXTURE: &str = "<collection matches=\"1\">\
        <package name=\"howdy\" project=\"hardware\">\
        <title>Howdy</title><description>Howdy packages</description>\
        </package>\
        </collection>";

    const NO_MATCHES_FIXTURE: &str = "<collection matches=\"0\"></collection>";

    const ALICE_GROUPS_FIXTURE: &str = "<directory count=\"1\">\
        <entry name=\"factory-maintainers\"/>\
        </directory>";

    const EMPTY_GROUP_LIST_FIXTURE: &str = "<directory count=\"0\"></directory>";

    const HARDWARE_META_FIXTURE: &str = "<project name=\"hardware\">\
        <title>Hardware</title>\
        <person userid=\"alice\" role=\"maintainer\"/>\
        <person userid=\"alice\" role=\"reviewer\"/>\
        <person userid=\"bob\" role=\"maintainer\"/>\
        </project>";

    const HARDWARE_META_WITH_GROUP_FIXTURE: &str = "<project name=\"hardware\">\
        <title>Hardware</title>\
        <person userid=\"alice\" role=\"maintainer\"/>\
        <person userid=\"alice\" role=\"maintainer\"/>\
        <group groupid=\"factory-maintainers\" role=\"bugowner\"/>\
        <group groupid=\"python-maintainers\" role=\"reviewer\"/>\
        </project>";

    const PYTHON_META_FIXTURE: &str = "<project name=\"devel:languages:python\">\
        <title>Python</title>\
        <person userid=\"alice\" role=\"bugowner\"/>\
        </project>";

    const HOWDY_META_FIXTURE: &str = "<package name=\"howdy\" project=\"hardware\">\
        <title>Howdy</title>\
        <person userid=\"alice\" role=\"maintainer\"/>\
        </package>";

    const ALICE_REPOS_FIXTURE: &str = r#"[{"owner": {"login": "alice"}, "name": "dotfiles", "full_name": "alice/dotfiles", "default_branch": "main", "private": false, "description": "My dotfiles", "clone_url": "https://src.opensuse.org/alice/dotfiles.git", "ssh_url": "git@src.opensuse.org:alice/dotfiles.git"}]"#;

    const ALICE_ORGS_FIXTURE: &str = r#"[{"username": "geckonia", "full_name": "Geckonia"}]"#;

    const GECKONIA_TEAMS_FIXTURE: &str = r#"[{"id": 7, "name": "owners", "description": "", "permission": "owner", "units": [], "units_map": {}, "includes_all_repositories": true, "can_create_org_repo": true}, {"id": 8, "name": "readers", "description": "", "permission": "none", "units": ["repo.code"], "units_map": {"repo.code": "read"}, "includes_all_repositories": false, "can_create_org_repo": false}]"#;

    const TEAM_7_REPOS_FIXTURE: &str = r#"[{"owner": {"login": "geckonia"}, "name": "geectl", "full_name": "geckonia/geectl", "default_branch": "main", "private": false, "description": "The geectl CLI", "clone_url": "https://src.opensuse.org/geckonia/geectl.git", "ssh_url": "git@src.opensuse.org:geckonia/geectl.git"}, {"owner": {"login": "alice"}, "name": "dotfiles", "full_name": "alice/dotfiles", "default_branch": "main", "private": false, "description": "My dotfiles", "clone_url": "https://src.opensuse.org/alice/dotfiles.git", "ssh_url": "git@src.opensuse.org:alice/dotfiles.git"}]"#;

    const TEAM_8_REPOS_FIXTURE: &str = r#"[{"owner": {"login": "geckonia"}, "name": "freshcrab", "full_name": "geckonia/freshcrab", "default_branch": "main", "private": false, "description": "The freshcrab updater", "clone_url": "https://src.opensuse.org/geckonia/freshcrab.git", "ssh_url": "git@src.opensuse.org:geckonia/freshcrab.git"}]"#;

    /// Team 8's repos plus the geectl repo: the same repository
    /// through two teams with different grants.
    const TEAM_8_REPOS_WITH_GEECTL_FIXTURE: &str = r#"[{"owner": {"login": "geckonia"}, "name": "freshcrab", "full_name": "geckonia/freshcrab", "default_branch": "main", "private": false, "description": "The freshcrab updater", "clone_url": "https://src.opensuse.org/geckonia/freshcrab.git", "ssh_url": "git@src.opensuse.org:geckonia/freshcrab.git"}, {"owner": {"login": "geckonia"}, "name": "geectl", "full_name": "geckonia/geectl", "default_branch": "main", "private": false, "description": "The geectl CLI", "clone_url": "https://src.opensuse.org/geckonia/geectl.git", "ssh_url": "git@src.opensuse.org:geckonia/geectl.git"}]"#;

    /// Team 7 (owners) plus a team with no repo grant at all:
    /// permission `none`, no `repo.code` entry.
    const GECKONIA_TEAMS_WITH_GRANTLESS_FIXTURE: &str = r#"[{"id": 7, "name": "owners", "description": "", "permission": "owner", "units": [], "units_map": {}, "includes_all_repositories": true, "can_create_org_repo": true}, {"id": 9, "name": "no-repo-access", "description": "", "permission": "none", "units": [], "units_map": {}, "includes_all_repositories": false, "can_create_org_repo": false}]"#;

    const ALICE_MEMBER_FIXTURE: &str = r#"{"login": "alice"}"#;

    fn obs_client<'a>(http: &'a dyn HttpClient) -> ObsClient<'a> {
        ObsClient::with_credentials(http, basic_credentials()).unwrap()
    }

    fn gitea_client<'a>(http: &'a dyn HttpClient) -> GiteaClient<'a> {
        GiteaClient::new(
            http,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap()
    }

    /// The group discovery every OBS list runs: the per-login
    /// group list, alice in factory-maintainers only.
    fn with_groups(http: FakeHttp) -> FakeHttp {
        http.with_get(
            "https://api.opensuse.org/group?login=alice",
            ALICE_GROUPS_FIXTURE,
        )
    }

    /// The searches with alice in factory-maintainers only: the
    /// match names the person or that group.
    fn http_with_all() -> FakeHttp {
        with_groups(FakeHttp::new())
            .with_get(
                "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                PROJECT_SEARCH_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                PACKAGE_SEARCH_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/hardware/_meta",
                HARDWARE_META_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/_meta",
                PYTHON_META_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/hardware/howdy/_meta",
                HOWDY_META_FIXTURE,
            )
    }

    fn query(login: &str) -> MembershipsByPerson {
        MembershipsByPerson {
            login: login.to_string(),
            roles: Vec::new(),
            kind: None,
            backend: None,
        }
    }

    #[test]
    fn list_rejects_an_empty_login_before_any_group_discovery() {
        // An empty login fails as invalid input before the
        // group-directory reads: no I/O is spent on a list that
        // cannot run, and a group failure cannot mask the invalid
        // input. A quoted login is fine: the person searches render
        // it through xpath_string_literal.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let client = MembershipClient::new(Some(&obs), None);
        let err = client
            .list(&query(""))
            .expect_err("an empty login fails before any read");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn validate_rejects_an_obs_backend_with_a_repository_kind() {
        let mut query = query("alice");
        query.backend = Some(PersonBackend::Obs);
        query.kind = Some(MembershipKind::Repository);
        let err = query
            .validate()
            .expect_err("repository is Gitea-only, not OBS");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("needs the Gitea backend"));
    }

    #[test]
    fn validate_rejects_a_gitea_backend_with_an_obs_kind() {
        for kind in [MembershipKind::Project, MembershipKind::Package] {
            let mut query = query("alice");
            query.backend = Some(PersonBackend::Gitea);
            query.kind = Some(kind);
            let err = query
                .validate()
                .expect_err("project/package is OBS-only, not Gitea");
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.to_string().contains("needs the OBS backend"));
        }
    }

    #[test]
    fn kind_spellings_round_trip() {
        assert_eq!(
            "project".parse::<MembershipKind>().unwrap(),
            MembershipKind::Project
        );
        assert_eq!(
            "package".parse::<MembershipKind>().unwrap(),
            MembershipKind::Package
        );
        assert_eq!(
            "repository".parse::<MembershipKind>().unwrap(),
            MembershipKind::Repository
        );
        assert_eq!(MembershipKind::Project.as_str(), "project");
        assert_eq!(MembershipKind::Package.as_str(), "package");
        assert_eq!(MembershipKind::Repository.as_str(), "repository");
        assert_eq!(MembershipKind::Project.source(), "obs");
        assert_eq!(MembershipKind::Package.source(), "obs");
        assert_eq!(MembershipKind::Repository.source(), "gitea");
    }

    #[test]
    fn kind_rejects_unknown() {
        let err = "repo"
            .parse::<MembershipKind>()
            .expect_err("an unknown kind must not parse");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn validate_rejects_an_empty_login() {
        let err = query("")
            .validate()
            .expect_err("an empty login must not validate");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn validate_rejects_an_empty_role() {
        let mut query = query("alice");
        query.roles = vec!["".to_string()];
        let err = query
            .validate()
            .expect_err("an empty role must not validate");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn list_returns_projects_then_packages_with_roles() {
        let http = http_with_all();
        let obs = obs_client(&http);
        let client = MembershipClient::new(Some(&obs), None);
        let list = client.list(&query("alice")).unwrap();
        let rows = &list.rows;
        assert_eq!(rows.len(), 3);
        // Projects first, sorted by name; the roles are the
        // login's only, in meta order, deduplicated.
        assert_eq!(rows[0].kind, MembershipKind::Project);
        assert_eq!(rows[0].name, "devel:languages:python");
        assert_eq!(rows[0].project, None);
        assert_eq!(rows[0].roles, vec!["bugowner"]);
        assert_eq!(rows[0].title.as_deref(), Some("Python"));
        assert_eq!(rows[1].kind, MembershipKind::Project);
        assert_eq!(rows[1].name, "hardware");
        assert_eq!(rows[1].roles, vec!["maintainer", "reviewer"]);
        assert_eq!(rows[2].kind, MembershipKind::Package);
        assert_eq!(rows[2].name, "howdy");
        assert_eq!(rows[2].project.as_deref(), Some("hardware"));
        assert_eq!(rows[2].roles, vec!["maintainer"]);
        assert_eq!(rows[2].title.as_deref(), Some("Howdy"));
        // Rows carry the meta already read for role resolution:
        // the full document, every person, not only the login.
        let python_meta = rows[0].project_meta().expect("project row carries meta");
        assert_eq!(python_meta.name, "devel:languages:python");
        assert!(rows[0].package_meta().is_none());
        let hardware_meta = rows[1].project_meta().expect("project row carries meta");
        assert_eq!(hardware_meta.persons.len(), 3);
        assert_eq!(hardware_meta.persons[2].name, "bob");
        let howdy_meta = rows[2].package_meta().expect("package row carries meta");
        assert_eq!(howdy_meta.name, "howdy");
        assert_eq!(howdy_meta.project, "hardware");
        assert!(rows[2].project_meta().is_none());
        assert!(list.skipped_items.is_empty());
        assert_eq!(list.matched, 3);
        // Group discovery (1 call) plus the two searches plus
        // one meta read per match.
        assert_eq!(http.get_calls().len(), 6);
    }

    #[test]
    fn list_role_filter_keeps_matching_rows_only() {
        let http = http_with_all();
        let obs = obs_client(&http);
        let client = MembershipClient::new(Some(&obs), None);
        let mut query = query("alice");
        query.roles = vec!["maintainer".to_string()];
        let list = client.list(&query).unwrap();
        assert_eq!(list.rows.len(), 2);
        assert_eq!(list.rows[0].name, "hardware");
        assert_eq!(list.rows[1].name, "howdy");
        // The filter ran after the match: two rows matched.
        assert_eq!(list.matched, 3);
    }

    #[test]
    fn list_role_filter_matches_case_insensitively_and_any_role() {
        let http = http_with_all();
        let obs = obs_client(&http);
        let client = MembershipClient::new(Some(&obs), None);
        let mut query = query("alice");
        query.roles = vec!["Maintainer".to_string(), "BUGOWNER".to_string()];
        let list = client.list(&query).unwrap();
        assert_eq!(list.rows.len(), 3);
        assert_eq!(list.matched, 3);
    }

    #[test]
    fn list_kind_filter_keeps_one_kind() {
        let http = http_with_all();
        let obs = obs_client(&http);
        let client = MembershipClient::new(Some(&obs), None);
        let mut query = query("alice");
        query.kind = Some(MembershipKind::Package);
        let list = client.list(&query).unwrap();
        assert_eq!(list.rows.len(), 1);
        assert_eq!(list.rows[0].kind, MembershipKind::Package);
        assert_eq!(list.rows[0].name, "howdy");
        // The kind filter skips the project search entirely.
        assert!(
            http.get_calls()
                .iter()
                .all(|call| !call.0.contains("/search/project"))
        );
    }

    #[test]
    fn list_records_a_row_whose_meta_404s_instead_of_dropping_it() {
        let http = with_groups(FakeHttp::new())
            .with_get(
                "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                PROJECT_SEARCH_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                PACKAGE_SEARCH_FIXTURE,
            )
            .with_get_error(
                "https://api.opensuse.org/source/hardware/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/_meta",
                PYTHON_META_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/hardware/howdy/_meta",
                HOWDY_META_FIXTURE,
            );
        let obs = obs_client(&http);
        let client = MembershipClient::new(Some(&obs), None);
        let list = client.list(&query("alice")).unwrap();
        assert_eq!(list.rows.len(), 2);
        assert_eq!(list.rows[0].name, "devel:languages:python");
        assert_eq!(list.rows[1].name, "howdy");
        assert_eq!(list.skipped_items.len(), 1);
        assert_eq!(list.skipped_items[0].reference, "hardware");
        assert_eq!(list.skipped_items[0].kind, ErrorKind::NotFound);
        assert!(!list.skipped_items[0].error.is_empty());
        assert_eq!(list.matched, 2);
    }

    #[test]
    fn list_records_a_package_whose_meta_404s() {
        let http = with_groups(FakeHttp::new())
            .with_get(
                "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                PROJECT_SEARCH_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                PACKAGE_SEARCH_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/hardware/_meta",
                HARDWARE_META_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/_meta",
                PYTHON_META_FIXTURE,
            )
            .with_get_error(
                "https://api.opensuse.org/source/hardware/howdy/_meta",
                ErrorKind::NotFound,
            );
        let obs = obs_client(&http);
        let client = MembershipClient::new(Some(&obs), None);
        let list = client.list(&query("alice")).unwrap();
        assert_eq!(list.rows.len(), 2);
        assert_eq!(list.skipped_items.len(), 1);
        assert_eq!(list.skipped_items[0].reference, "hardware/howdy");
        assert_eq!(list.skipped_items[0].kind, ErrorKind::NotFound);
    }

    #[test]
    fn list_fails_when_a_meta_read_fails() {
        let http = with_groups(FakeHttp::new())
            .with_get(
                "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                PROJECT_SEARCH_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                PACKAGE_SEARCH_FIXTURE,
            )
            .with_get_error(
                "https://api.opensuse.org/source/hardware/_meta",
                ErrorKind::ServerError,
            );
        let obs = obs_client(&http);
        let client = MembershipClient::new(Some(&obs), None);
        let err = client
            .list(&query("alice"))
            .expect_err("a failing meta read must fail the list");
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn list_with_no_matches_returns_empty_without_meta_reads() {
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/group?login=alice",
                EMPTY_GROUP_LIST_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27alice%27&limit=1000&offset=0",
                NO_MATCHES_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27alice%27&limit=1000&offset=0",
                NO_MATCHES_FIXTURE,
            );
        let obs = obs_client(&http);
        let client = MembershipClient::new(Some(&obs), None);
        let list = client.list(&query("alice")).unwrap();
        assert!(list.rows.is_empty());
        assert!(list.skipped_items.is_empty());
        assert_eq!(list.matched, 0);
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn list_without_any_arm_fails_closed() {
        let client = MembershipClient::new(None, None);
        let err = client
            .list(&query("alice"))
            .expect_err("a list without credentials must fail closed");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        // A --kind repository query with no backend named reaches
        // the same fail-closed refusal: equivalent credential
        // failures return the same kind (and exit code) on both
        // arms, not ConfigError on one and MissingCredentials on
        // the other.
        let mut repository_query = query("alice");
        repository_query.kind = Some(MembershipKind::Repository);
        let err = client
            .list(&repository_query)
            .expect_err("a repository list without credentials must fail closed");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
    }

    #[test]
    fn list_keeps_a_row_whose_meta_no_longer_names_the_login() {
        let http = with_groups(FakeHttp::new())
            .with_get(
                "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                PROJECT_SEARCH_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                NO_MATCHES_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/hardware/_meta",
                "<project name=\"hardware\"><title>Hardware</title>\
                <person userid=\"bob\" role=\"maintainer\"/></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/_meta",
                PYTHON_META_FIXTURE,
            );
        let obs = obs_client(&http);
        let client = MembershipClient::new(Some(&obs), None);
        let list = client.list(&query("alice")).unwrap();
        assert_eq!(list.rows.len(), 2);
        assert_eq!(list.rows[0].name, "devel:languages:python");
        assert_eq!(list.rows[1].name, "hardware");
        assert!(list.rows[1].roles.is_empty());
        // …but a role filter drops the empty row, and the match
        // count still says a row matched.
        let mut filtered = query("alice");
        filtered.roles = vec!["maintainer".to_string()];
        let list = client.list(&filtered).unwrap();
        assert!(list.rows.is_empty());
        assert_eq!(list.matched, 2);
    }

    #[test]
    fn list_adds_group_roles_and_dedupes_them() {
        let http = with_groups(FakeHttp::new())
            .with_get(
                "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                PROJECT_SEARCH_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                NO_MATCHES_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/hardware/_meta",
                HARDWARE_META_WITH_GROUP_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/_meta",
                PYTHON_META_FIXTURE,
            );
        let obs = obs_client(&http);
        let client = MembershipClient::new(Some(&obs), None);
        let list = client.list(&query("alice")).unwrap();
        // hardware: direct maintainer twice (deduped to one),
        // plus bugowner through factory-maintainers; the
        // python-maintainers reviewer does not apply — alice is
        // not in that group.
        let hardware = list
            .rows
            .iter()
            .find(|row| row.name == "hardware")
            .expect("hardware must list");
        assert_eq!(hardware.roles, vec!["maintainer", "bugowner"]);
    }

    #[test]
    fn list_discovers_a_project_matched_only_through_a_group() {
        let group_only_search = "<collection matches=\"1\">\
            <project name=\"devel:languages:python\">\
            <title>Python</title><description>Python packages</description>\
            </project>\
            </collection>";
        // carol is in factory-maintainers only: no direct person
        // match anywhere, so the group term is the only match.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/group?login=carol",
                ALICE_GROUPS_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27carol%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                group_only_search,
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27carol%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                NO_MATCHES_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/_meta",
                "<project name=\"devel:languages:python\"><title>Python</title>\
                <group groupid=\"factory-maintainers\" role=\"maintainer\"/></project>",
            );
        let obs = obs_client(&http);
        let client = MembershipClient::new(Some(&obs), None);
        let list = client.list(&query("carol")).unwrap();
        assert_eq!(list.rows.len(), 1);
        assert_eq!(list.rows[0].name, "devel:languages:python");
        assert_eq!(list.rows[0].roles, vec!["maintainer"]);
    }

    #[test]
    fn list_sorts_packages_by_project_then_name() {
        let two_packages = "<collection matches=\"2\">\
            <package name=\"zebra\" project=\"devel:languages:python\">\
            <title>Zebra</title></package>\
            <package name=\"apple\" project=\"hardware\">\
            <title>Apple</title></package>\
            </collection>";
        let http = with_groups(FakeHttp::new())
            .with_get(
                "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                NO_MATCHES_FIXTURE,
            )
            .with_get(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                two_packages,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/zebra/_meta",
                "<package name=\"zebra\" project=\"devel:languages:python\"><title>Zebra</title>\
                <person userid=\"alice\" role=\"maintainer\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/hardware/apple/_meta",
                "<package name=\"apple\" project=\"hardware\"><title>Apple</title>\
                <person userid=\"alice\" role=\"maintainer\"/></package>",
            );
        let obs = obs_client(&http);
        let client = MembershipClient::new(Some(&obs), None);
        let list = client.list(&query("alice")).unwrap();
        assert_eq!(list.rows.len(), 2);
        // Sorted by project first, whatever the search order was.
        assert_eq!(
            list.rows[0].project.as_deref(),
            Some("devel:languages:python")
        );
        assert_eq!(list.rows[0].name, "zebra");
        assert_eq!(list.rows[0].title.as_deref(), Some("Zebra"));
        assert_eq!(list.rows[1].project.as_deref(), Some("hardware"));
        assert_eq!(list.rows[1].name, "apple");
        assert_eq!(list.rows[1].title.as_deref(), Some("Apple"));
    }

    fn gitea_http_with_orgs() -> FakeHttp {
        FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/repos?page=1&limit=50",
                ALICE_REPOS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/orgs?page=1&limit=50",
                ALICE_ORGS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/orgs/geckonia/teams?page=1&limit=50",
                GECKONIA_TEAMS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7/members/alice",
                ALICE_MEMBER_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7/repos?page=1&limit=50",
                TEAM_7_REPOS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/8/members/alice",
                ALICE_MEMBER_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/8/repos?page=1&limit=50",
                TEAM_8_REPOS_FIXTURE,
            )
    }

    #[test]
    fn list_gitea_arm_lists_owned_and_team_repos_merged() {
        let http = gitea_http_with_orgs();
        let gitea = gitea_client(&http);
        let client = MembershipClient::new(None, Some(&gitea));
        let list = client.list(&query("alice")).unwrap();
        // dotfiles is owned and in team 7: one row, both roles.
        // geectl comes from team 7 (owner), freshcrab from
        // team 8 (read via units_map repo.code).
        assert_eq!(list.rows.len(), 3);
        assert_eq!(list.rows[0].kind, MembershipKind::Repository);
        assert_eq!(list.rows[0].name, "alice/dotfiles");
        assert_eq!(list.rows[0].roles, vec!["owner"]);
        assert_eq!(list.rows[0].title.as_deref(), Some("My dotfiles"));
        assert_eq!(list.rows[1].name, "geckonia/freshcrab");
        assert_eq!(list.rows[1].roles, vec!["read"]);
        assert_eq!(list.rows[2].name, "geckonia/geectl");
        assert_eq!(list.rows[2].roles, vec!["owner"]);
        assert!(list.skipped_items.is_empty());
        assert_eq!(list.matched, 3);
    }

    #[test]
    fn list_gitea_arm_skips_a_team_the_caller_cannot_see() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/repos?page=1&limit=50",
                ALICE_REPOS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/orgs?page=1&limit=50",
                ALICE_ORGS_FIXTURE,
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/orgs/geckonia/teams?page=1&limit=50",
                ErrorKind::AuthFailed,
            );
        let gitea = gitea_client(&http);
        let client = MembershipClient::new(None, Some(&gitea));
        let list = client.list(&query("alice")).unwrap();
        // The owned repo still lists; the org is skipped, named.
        assert_eq!(list.rows.len(), 1);
        assert_eq!(list.rows[0].name, "alice/dotfiles");
        assert_eq!(list.skipped_items.len(), 1);
        assert_eq!(list.skipped_items[0].reference, "gitea org geckonia");
        assert_eq!(list.skipped_items[0].kind, ErrorKind::AuthFailed);
    }

    #[test]
    fn list_gitea_arm_merges_distinct_roles_from_two_teams() {
        // geectl is in team 7 (owner) and in team 8 (read):
        // one row, both roles, in team-list order.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/repos?page=1&limit=50",
                ALICE_REPOS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/orgs?page=1&limit=50",
                ALICE_ORGS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/orgs/geckonia/teams?page=1&limit=50",
                GECKONIA_TEAMS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7/members/alice",
                ALICE_MEMBER_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7/repos?page=1&limit=50",
                TEAM_7_REPOS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/8/members/alice",
                ALICE_MEMBER_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/8/repos?page=1&limit=50",
                TEAM_8_REPOS_WITH_GEECTL_FIXTURE,
            );
        let gitea = gitea_client(&http);
        let client = MembershipClient::new(None, Some(&gitea));
        let list = client.list(&query("alice")).unwrap();
        assert_eq!(list.rows.len(), 3);
        assert_eq!(list.rows[2].name, "geckonia/geectl");
        assert_eq!(list.rows[2].roles, vec!["owner", "read"]);
        assert!(list.skipped_items.is_empty());
    }

    #[test]
    fn list_gitea_arm_skips_a_team_whose_repos_it_cannot_read() {
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/repos?page=1&limit=50",
                ALICE_REPOS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/orgs?page=1&limit=50",
                ALICE_ORGS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/orgs/geckonia/teams?page=1&limit=50",
                GECKONIA_TEAMS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7/members/alice",
                ALICE_MEMBER_FIXTURE,
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/teams/7/repos?page=1&limit=50",
                ErrorKind::AuthFailed,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/8/members/alice",
                ALICE_MEMBER_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/8/repos?page=1&limit=50",
                TEAM_8_REPOS_FIXTURE,
            );
        let gitea = gitea_client(&http);
        let client = MembershipClient::new(None, Some(&gitea));
        let list = client.list(&query("alice")).unwrap();
        // Team 7's repos are skipped, named; team 8 still lists.
        assert_eq!(list.rows.len(), 2);
        assert_eq!(list.rows[0].name, "alice/dotfiles");
        assert_eq!(list.rows[1].name, "geckonia/freshcrab");
        assert_eq!(list.skipped_items.len(), 1);
        assert_eq!(list.skipped_items[0].reference, "gitea team 7 (geckonia)");
        assert_eq!(list.skipped_items[0].kind, ErrorKind::AuthFailed);
    }

    #[test]
    fn list_gitea_arm_skips_a_team_the_login_is_not_a_member_of() {
        // Team 8's member read 404s: alice is not in that team,
        // so its repositories are not read at all — no row, and
        // no skip recorded, since nothing was refused.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/repos?page=1&limit=50",
                ALICE_REPOS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/orgs?page=1&limit=50",
                ALICE_ORGS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/orgs/geckonia/teams?page=1&limit=50",
                GECKONIA_TEAMS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7/members/alice",
                ALICE_MEMBER_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7/repos?page=1&limit=50",
                TEAM_7_REPOS_FIXTURE,
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/teams/8/members/alice",
                ErrorKind::NotFound,
            );
        let gitea = gitea_client(&http);
        let client = MembershipClient::new(None, Some(&gitea));
        let list = client.list(&query("alice")).unwrap();
        assert_eq!(list.rows.len(), 2);
        assert_eq!(list.rows[0].name, "alice/dotfiles");
        assert_eq!(list.rows[1].name, "geckonia/geectl");
        assert!(list.skipped_items.is_empty());
        assert_eq!(list.matched, 2);
    }

    #[test]
    fn list_gitea_arm_skips_a_team_with_no_repo_grant() {
        // Team 9 has permission `none` and no `repo.code` grant:
        // it contributes no repositories and no skip — there is
        // nothing it could have listed.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/repos?page=1&limit=50",
                ALICE_REPOS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/orgs?page=1&limit=50",
                ALICE_ORGS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/orgs/geckonia/teams?page=1&limit=50",
                GECKONIA_TEAMS_WITH_GRANTLESS_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7/members/alice",
                ALICE_MEMBER_FIXTURE,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/teams/7/repos?page=1&limit=50",
                TEAM_7_REPOS_FIXTURE,
            );
        let gitea = gitea_client(&http);
        let client = MembershipClient::new(None, Some(&gitea));
        let list = client.list(&query("alice")).unwrap();
        assert_eq!(list.rows.len(), 2);
        assert_eq!(list.rows[0].name, "alice/dotfiles");
        assert_eq!(list.rows[1].name, "geckonia/geectl");
        assert!(list.skipped_items.is_empty());
    }

    #[test]
    fn list_gitea_arm_skips_org_discovery_it_cannot_read() {
        // The org list refuses the caller: the owned repos still
        // list, and the skip is recorded.
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/users/alice/repos?page=1&limit=50",
                ALICE_REPOS_FIXTURE,
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/users/alice/orgs?page=1&limit=50",
                ErrorKind::AuthFailed,
            );
        let gitea = gitea_client(&http);
        let client = MembershipClient::new(None, Some(&gitea));
        let list = client.list(&query("alice")).unwrap();
        assert_eq!(list.rows.len(), 1);
        assert_eq!(list.rows[0].name, "alice/dotfiles");
        assert_eq!(list.skipped_items.len(), 1);
        assert_eq!(list.skipped_items[0].reference, "gitea orgs for alice");
        assert_eq!(list.skipped_items[0].kind, ErrorKind::AuthFailed);
    }

    #[test]
    fn list_gitea_arm_treats_an_unknown_user_as_empty() {
        let http = FakeHttp::new()
            .with_get_error(
                "https://src.opensuse.org/api/v1/users/nobody/repos?page=1&limit=50",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://src.opensuse.org/api/v1/users/nobody/orgs?page=1&limit=50",
                ErrorKind::NotFound,
            );
        let gitea = gitea_client(&http);
        let client = MembershipClient::new(None, Some(&gitea));
        let list = client.list(&query("nobody")).unwrap();
        assert!(list.rows.is_empty());
        assert!(list.skipped_items.is_empty());
    }

    #[test]
    fn list_both_arms_runs_obs_first_then_gitea() {
        let obs_http = http_with_all();
        let obs = obs_client(&obs_http);
        let gitea_http = gitea_http_with_orgs();
        let gitea = gitea_client(&gitea_http);
        let client = MembershipClient::new(Some(&obs), Some(&gitea));
        let list = client.list(&query("alice")).unwrap();
        assert_eq!(list.rows.len(), 6);
        assert_eq!(list.rows[0].kind, MembershipKind::Project);
        assert_eq!(list.rows[2].kind, MembershipKind::Package);
        assert_eq!(list.rows[3].kind, MembershipKind::Repository);
        assert_eq!(list.rows[5].name, "geckonia/geectl");
        // Repository rows read no meta and carry none.
        assert!(list.rows[3].meta.is_none());
        assert!(list.rows[3].project_meta().is_none());
        assert!(list.rows[3].package_meta().is_none());
    }

    #[test]
    fn list_kind_repository_runs_only_the_gitea_arm() {
        let gitea_http = gitea_http_with_orgs();
        let gitea = gitea_client(&gitea_http);
        let client = MembershipClient::new(None, Some(&gitea));
        let mut query = query("alice");
        query.kind = Some(MembershipKind::Repository);
        let list = client.list(&query).unwrap();
        assert_eq!(list.rows.len(), 3);
        assert!(
            list.rows
                .iter()
                .all(|row| row.kind == MembershipKind::Repository)
        );
    }

    #[test]
    fn list_kind_repository_without_a_gitea_arm_fails_closed() {
        let http = http_with_all();
        let obs = obs_client(&http);
        let client = MembershipClient::new(Some(&obs), None);
        let mut query = query("alice");
        query.kind = Some(MembershipKind::Repository);
        let err = client
            .list(&query)
            .expect_err("a repository list without a Gitea arm must fail closed");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(err.to_string().contains("Gitea"));
    }

    #[test]
    fn list_backend_obs_runs_only_the_obs_arm() {
        let obs_http = http_with_all();
        let obs = obs_client(&obs_http);
        let gitea_http = gitea_http_with_orgs();
        let gitea = gitea_client(&gitea_http);
        let client = MembershipClient::new(Some(&obs), Some(&gitea));
        let mut query = query("alice");
        query.backend = Some(PersonBackend::Obs);
        let list = client.list(&query).unwrap();
        assert_eq!(list.rows.len(), 3);
        assert!(
            list.rows
                .iter()
                .all(|row| row.kind != MembershipKind::Repository)
        );
        assert!(gitea_http.get_calls().is_empty());
    }

    #[test]
    fn list_backend_gitea_runs_only_the_gitea_arm() {
        let obs_http = http_with_all();
        let obs = obs_client(&obs_http);
        let gitea_http = gitea_http_with_orgs();
        let gitea = gitea_client(&gitea_http);
        let client = MembershipClient::new(Some(&obs), Some(&gitea));
        let mut query = query("alice");
        query.backend = Some(PersonBackend::Gitea);
        let list = client.list(&query).unwrap();
        assert_eq!(list.rows.len(), 3);
        assert!(
            list.rows
                .iter()
                .all(|row| row.kind == MembershipKind::Repository)
        );
        assert!(obs_http.get_calls().is_empty());
    }

    #[test]
    fn list_backend_obs_without_an_obs_arm_fails_closed() {
        let gitea_http = gitea_http_with_orgs();
        let gitea = gitea_client(&gitea_http);
        let client = MembershipClient::new(None, Some(&gitea));
        let mut query = query("alice");
        query.backend = Some(PersonBackend::Obs);
        let err = client
            .list(&query)
            .expect_err("an OBS-scoped list without an OBS arm must fail closed");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(err.to_string().contains("OBS credentials"));
    }

    #[test]
    fn list_backend_gitea_without_a_gitea_arm_fails_closed() {
        let http = http_with_all();
        let obs = obs_client(&http);
        let client = MembershipClient::new(Some(&obs), None);
        let mut query = query("alice");
        query.backend = Some(PersonBackend::Gitea);
        let err = client
            .list(&query)
            .expect_err("a Gitea-scoped list without a Gitea arm must fail closed");
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(err.to_string().contains("Gitea"));
    }
}
