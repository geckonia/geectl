//! Staging pull requests on the Gitea instance: the project
//! pull requests that group package pull requests through
//! `PR:` body references and the `staging/*` labels.
//!
//! A package pull request in the backlog carries the
//! `staging/Backlog` label and a body listing the package pull
//! requests it stages, one `PR: <owner>/<repo>#<number>` line
//! each. Grouping moves those references into one target
//! project pull request labelled `staging/In Progress` and
//! closes the grouped sources; removing takes package pull
//! requests back out of a target, reverting or dropping their
//! submodules in the target's head branch; searching lists the
//! open project pull requests by staging label, optionally
//! requiring every referenced package pull request to stand
//! approved.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use crate::branch_marker::validate_git_branch_name;
use crate::error::{ErrorKind, GeectlError};
use crate::git_ops::{
    clone_repo, commit_staged, git, git_network, git_status, head_sha, resolve_rev,
};
use crate::gitea::{
    GiteaClient, GiteaPullRequest, GiteaPullRequestState, GiteaReview, PrCreateOptions,
    PrEditOptions, validate_gitea_name,
};
use crate::obs::DryRun;
use crate::url::{build_url, normalize_authority};

/// The label a staging project pull request carries while it
/// waits to be grouped.
pub const STAGING_BACKLOG_LABEL: &str = "staging/Backlog";
/// The label a staging project pull request carries once it is
/// being built and reviewed as one group.
pub const STAGING_IN_PROGRESS_LABEL: &str = "staging/In Progress";
/// The label a staging project pull request carries while it
/// is parked.
pub const STAGING_ON_HOLD_LABEL: &str = "staging/On Hold";

/// Which staging label a search selects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StagingType {
    /// `staging/Backlog`.
    Backlog,
    /// `staging/In Progress`.
    InProgress,
    /// `staging/On Hold`.
    OnHold,
}

impl StagingType {
    /// The label name on the wire.
    pub fn label(self) -> &'static str {
        match self {
            StagingType::Backlog => STAGING_BACKLOG_LABEL,
            StagingType::InProgress => STAGING_IN_PROGRESS_LABEL,
            StagingType::OnHold => STAGING_ON_HOLD_LABEL,
        }
    }

    /// The command-line spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            StagingType::Backlog => "backlog",
            StagingType::InProgress => "in-progress",
            StagingType::OnHold => "on-hold",
        }
    }
}

/// The review state a search requires of every referenced
/// package pull request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageReviewState {
    /// Every referenced package pull request is open and not
    /// a draft and stands approved at its current head: at
    /// least one approval recorded against that head, and no
    /// reviewer's latest verdict is anything but such an
    /// approval.
    Approved,
    /// No review filter.
    All,
}

impl PackageReviewState {
    /// The command-line spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            PackageReviewState::Approved => "approved",
            PackageReviewState::All => "all",
        }
    }
}

/// One pull request on the Gitea instance, as a `PR:` body
/// reference names it: owner, repo, and number.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StagingPrRef {
    /// The repo owner.
    pub owner: String,
    /// The repo name.
    pub repo: String,
    /// The pull request number.
    pub number: u64,
}

impl fmt::Display for StagingPrRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}#{}", self.owner, self.repo, self.number)
    }
}

impl StagingPrRef {
    /// Parse `owner/repo#number`, `owner/repo!number`, or the
    /// same with a `gitea:` prefix. Anything else is an invalid
    /// input naming the reference.
    pub fn parse(value: &str) -> Result<Self, GeectlError> {
        let rest = value.strip_prefix("gitea:").unwrap_or(value);
        let (repo_part, number) = rest
            .split_once('#')
            .or_else(|| rest.split_once('!'))
            .ok_or_else(|| invalid_ref(value))?;
        let (owner, repo) = repo_part
            .split_once('/')
            .ok_or_else(|| invalid_ref(value))?;
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        let number: u64 = number.parse().map_err(|_| invalid_ref(value))?;
        if number == 0 {
            return Err(invalid_ref(value));
        }
        Ok(StagingPrRef {
            owner: owner.to_string(),
            repo: repo.to_string(),
            number,
        })
    }

    /// Whether two references name the same pull request. Gitea
    /// owner and repo names are case-insensitive.
    pub fn same(&self, other: &StagingPrRef) -> bool {
        self.owner.eq_ignore_ascii_case(&other.owner)
            && self.repo.eq_ignore_ascii_case(&other.repo)
            && self.number == other.number
    }
}

fn invalid_ref(value: &str) -> GeectlError {
    GeectlError::new(
        ErrorKind::InvalidInput,
        format!("invalid pull-request reference: {value:?} (expected owner/repo#number)"),
    )
}

/// Parse the `PR:` references in a pull request body: one
/// `PR: <owner>/<repo>#<number>` (or `!`) line each, or a pull
/// request URL under `base_url`. A `PR:` line that names
/// neither is an invalid input naming the line: a reference
/// the parser cannot read must not silently drop a package
/// from the group.
pub fn parse_pr_references(body: &str, base_url: &str) -> Result<Vec<StagingPrRef>, GeectlError> {
    let mut references = Vec::new();
    for line in body.lines() {
        let Some(rest) = line.strip_prefix("PR:") else {
            continue;
        };
        let rest = rest.trim();
        if let Ok(reference) = StagingPrRef::parse(rest) {
            references.push(reference);
            continue;
        }
        if let Some(reference) = parse_pr_url(rest, base_url) {
            references.push(reference);
            continue;
        }
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("unable to parse pull request reference: {rest:?}"),
        ));
    }
    Ok(references)
}

/// Parse `<base>/<owner>/<repo>/pulls/<number>` into a
/// reference; `None` when the value is not that shape under
/// this instance.
fn parse_pr_url(value: &str, base_url: &str) -> Option<StagingPrRef> {
    let rest = value.strip_prefix(base_url.trim_end_matches('/'))?;
    let rest = rest.strip_prefix('/')?;
    let mut parts = rest.split('/');
    let owner = parts.next()?;
    let repo = parts.next()?;
    if parts.next()? != "pulls" {
        return None;
    }
    let number: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || number == 0 {
        return None;
    }
    validate_gitea_name(owner, "owner").ok()?;
    validate_gitea_name(repo, "repo").ok()?;
    Some(StagingPrRef {
        owner: owner.to_string(),
        repo: repo.to_string(),
        number,
    })
}

/// Add `PR:` reference lines to a body, after the last
/// existing reference line (at the top when there is none).
/// A reference the body already carries is not added twice.
/// An unreadable `PR:` line is an error: discarding the
/// references that did parse would lose packages from the
/// group.
pub fn add_pr_references(
    body: &str,
    references: &[StagingPrRef],
    base_url: &str,
) -> Result<String, GeectlError> {
    let existing = parse_pr_references(body, base_url)?;
    let mut additions = String::new();
    for reference in references {
        if existing.iter().any(|known| known.same(reference)) {
            continue;
        }
        additions.push_str(&format!("PR: {reference}\n"));
    }
    if additions.is_empty() {
        return Ok(body.to_string());
    }
    // The insertion point: the end of the last `PR:` line,
    // newline included when there is one.
    let mut pos = 0;
    let mut offset = 0;
    for line in body.split_inclusive('\n') {
        offset += line.len();
        if line.starts_with("PR:") {
            pos = offset;
        }
    }
    let mut out = String::with_capacity(body.len() + additions.len() + 1);
    out.push_str(&body[..pos]);
    if pos > 0 && !body[..pos].ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&additions);
    out.push_str(&body[pos..]);
    Ok(out)
}

/// Remove the `PR:` lines naming `references` from a body. A
/// line that does not parse as a reference stays: removal
/// never guesses at body text it cannot read.
pub fn remove_pr_references(body: &str, references: &[StagingPrRef], base_url: &str) -> String {
    let mut out = String::with_capacity(body.len());
    for line in body.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\n', '\r']);
        let drop = trimmed
            .strip_prefix("PR:")
            .map(str::trim)
            .and_then(|rest| {
                StagingPrRef::parse(rest)
                    .ok()
                    .or_else(|| parse_pr_url(rest, base_url))
            })
            .is_some_and(|reference| references.iter().any(|known| known.same(&reference)));
        if !drop {
            out.push_str(line);
        }
    }
    out
}

/// Whether a package pull request stands approved at
/// `head_sha`: at least one approval, and every reviewer's
/// latest verdict (comment and dismissed reviews aside) is
/// an approval recorded against that head. A stale approval
/// approves a head that no longer stands, and an unpinned
/// one approves no head that can be named: neither is
/// current. A team review counts under the team's name.
fn reviews_approved(reviews: &[GiteaReview], head_sha: &str) -> bool {
    let mut latest: BTreeMap<String, (&str, Option<&str>)> = BTreeMap::new();
    for review in reviews {
        if review.dismissed || review.state == "COMMENT" {
            continue;
        }
        let who = match (&review.user, &review.team) {
            (Some(user), _) => user.login.to_ascii_lowercase(),
            (None, Some(team)) => format!("team:{}", team.name.to_ascii_lowercase()),
            (None, None) => continue,
        };
        latest.insert(who, (review.state.as_str(), review.commit_id.as_deref()));
    }
    !latest.is_empty()
        && latest.values().all(|(state, commit_id)| {
            *state == "APPROVED"
                && commit_id.is_some_and(|commit| commit.eq_ignore_ascii_case(head_sha))
        })
}

/// The title a group gets when none is named: the referenced
/// package repos, at most five named, the rest counted.
fn group_title(references: &[StagingPrRef]) -> String {
    let mut packages: Vec<&str> = references.iter().map(|r| r.repo.as_str()).collect();
    packages.sort_unstable();
    packages.dedup();
    let shown = packages.len().min(5);
    let mut title = format!("Update packages: {}", packages[..shown].join(", "));
    if packages.len() > shown {
        title.push_str(&format!(" + {} more", packages.len() - shown));
    }
    title
}

/// A UTC timestamp as `YYYY-MM-DD_HH-MM-SS`, from seconds
/// since the epoch. The civil-date conversion is the standard
/// days-from-epoch algorithm; no clock library is needed for
/// one branch suffix.
fn timestamp_utc(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let secs = epoch_secs % 86_400;
    let (hour, minute, second) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    // Shift the epoch to 0000-03-01 so leap days end each year.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}_{hour:02}-{minute:02}-{second:02}")
}

/// The default branch a new group pull request is cut on:
/// `for/<target-branch>/group-<timestamp>`.
fn default_group_branch(target_branch: &str) -> String {
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("for/{target_branch}/group-{}", timestamp_utc(epoch))
}

/// Options for a staging search.
#[derive(Debug, Clone)]
pub struct StagingSearchOptions {
    /// The staging label to select.
    pub staging_type: StagingType,
    /// The review state required of referenced package pull
    /// requests.
    pub package_review_state: PackageReviewState,
    /// Only pull requests targeting one of these branches;
    /// empty selects every branch.
    pub target_branches: Vec<String>,
}

/// One staging search hit: the project pull request and the
/// package pull requests its body references.
#[derive(Debug, Clone)]
pub struct StagingSearchEntry {
    /// The project pull request.
    pub pr: GiteaPullRequest,
    /// The referenced package pull requests.
    pub references: Vec<StagingPrRef>,
}

/// The result of a staging search.
#[derive(Debug, Clone)]
pub struct StagingSearchResult {
    /// The matching project pull requests, by number.
    pub entries: Vec<StagingSearchEntry>,
    /// Project pull requests skipped for carrying no `PR:`
    /// references.
    pub skipped: Vec<StagingPrRef>,
}

/// Options for grouping staging pull requests.
#[derive(Debug, Clone, Default)]
pub struct StagingGroupOptions {
    /// The source project pull requests to group, named
    /// explicitly. Empty selects by `target_repo` and
    /// `source_owners` instead.
    pub sources: Vec<StagingPrRef>,
    /// The target project pull request to group into; a new
    /// one is created when unset.
    pub target: Option<StagingPrRef>,
    /// Select the sources from this repo instead of naming
    /// them: the open backlog pull requests whose head owner
    /// is one of `source_owners`.
    pub target_repo: Option<(String, String)>,
    /// The head owners selecting sources with `target_repo`.
    pub source_owners: Vec<String>,
    /// The title of a newly created target. Conflicts with
    /// `target`: an existing target keeps its title.
    pub title: Option<String>,
    /// The owner of the fork a new target is created from.
    /// Conflicts with `target`. The token owner when unset and
    /// the target repo is not pushable.
    pub fork_owner: Option<String>,
    /// The branch a new target is created from. Conflicts with
    /// `target`.
    pub fork_branch: Option<String>,
    /// Remove the `PR:` references from each grouped source
    /// before closing it.
    pub remove_pr_references: bool,
    /// Force-push the group branch on the fork when it already
    /// exists there.
    pub force: bool,
}

/// The result of grouping staging pull requests.
#[derive(Debug, Clone)]
pub struct StagingGroupResult {
    /// The target project pull request after grouping.
    pub target: GiteaPullRequest,
    /// Whether the target was created by this call.
    pub created: bool,
    /// The grouped source pull requests.
    pub grouped: Vec<StagingPrRef>,
    /// The package pull request references the target now
    /// carries from this grouping.
    pub references: Vec<StagingPrRef>,
    /// The grouped sources that were closed.
    pub closed: Vec<StagingPrRef>,
    /// Non-fatal failures, named: a label that could not be
    /// set, a source that could not be closed. The grouping
    /// itself stands.
    pub warnings: Vec<String>,
}

/// Options for removing package pull requests from a staging
/// project pull request.
#[derive(Debug, Clone)]
pub struct StagingRemoveOptions {
    /// The project pull request to modify.
    pub target: StagingPrRef,
    /// The package pull requests to remove from it.
    pub remove: Vec<StagingPrRef>,
    /// Close each removed package pull request afterwards.
    pub close_removed: bool,
}

/// The result of removing package pull requests from a
/// staging project pull request.
#[derive(Debug, Clone)]
pub struct StagingRemoveResult {
    /// The target project pull request after removal.
    pub target: GiteaPullRequest,
    /// The removed package pull requests.
    pub removed: Vec<StagingPrRef>,
    /// The removed pull requests that were closed.
    pub closed: Vec<StagingPrRef>,
    /// The head commit pushed to the target's branch.
    pub commit: String,
    /// Non-fatal failures, named: a removed pull request that
    /// could not be closed. The removal itself stands.
    pub warnings: Vec<String>,
}

impl StagingGroupOptions {
    /// The checks that need no server read: the option
    /// conflicts and the named coordinates. Runs before the
    /// dry-run guard, so a malformed grouping fails in dry-run
    /// too.
    fn validate(&self) -> Result<(), GeectlError> {
        if self.target.is_some() {
            for (flag, set) in [
                ("--title", self.title.is_some()),
                ("--fork-owner", self.fork_owner.is_some()),
                ("--fork-branch", self.fork_branch.is_some()),
                ("--force", self.force),
            ] {
                if set {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("{flag} conflicts with --target"),
                    ));
                }
            }
        }
        if !self.sources.is_empty() && self.target_repo.is_some() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--target-repo conflicts with a list of pull request references",
            ));
        }
        if self.target_repo.is_some() && self.source_owners.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--target-repo requires --source-owner",
            ));
        }
        if self.sources.is_empty() && self.target_repo.is_none() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "either a list of pull request references or --target-repo with --source-owner is required",
            ));
        }
        if let Some(target) = &self.target
            && self.sources.iter().any(|source| source.same(target))
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "target pull request was found among pull requests for grouping",
            ));
        }
        for (index, source) in self.sources.iter().enumerate() {
            if self.sources[..index].iter().any(|known| known.same(source)) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("pull request {source} is listed twice"),
                ));
            }
        }
        if let Some(title) = &self.title
            && title.trim().is_empty()
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "--title must not be empty",
            ));
        }
        if let Some(owner) = &self.fork_owner {
            validate_gitea_name(owner, "fork owner")?;
        }
        if let Some(branch) = &self.fork_branch {
            validate_git_branch_name(branch)?;
        }
        if let Some((owner, repo)) = &self.target_repo {
            validate_gitea_name(owner, "owner")?;
            validate_gitea_name(repo, "repo")?;
        }
        for owner in &self.source_owners {
            validate_gitea_name(owner, "source owner")?;
        }
        Ok(())
    }

    /// The dry-run plan line: what grouping would do, from the
    /// named coordinates alone.
    fn plan(&self) -> String {
        let sources = if self.sources.is_empty() {
            let (owner, repo) = self.target_repo.as_ref().expect("validated");
            format!(
                "the backlog pull requests in {owner}/{repo} from {}",
                self.source_owners.join(", ")
            )
        } else {
            self.sources
                .iter()
                .map(|source| source.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        match &self.target {
            Some(target) => format!("group staging pull requests {sources} into {target}"),
            None => format!("group staging pull requests {sources} into a new target pull request"),
        }
    }
}

impl StagingRemoveOptions {
    /// The checks that need no server read.
    fn validate(&self) -> Result<(), GeectlError> {
        if self.remove.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "at least one package pull request to remove is required",
            ));
        }
        if self
            .remove
            .iter()
            .any(|reference| reference.same(&self.target))
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "target pull request was found among pull requests for removal",
            ));
        }
        for (index, reference) in self.remove.iter().enumerate() {
            if self.remove[..index]
                .iter()
                .any(|known| known.same(reference))
            {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("pull request {reference} is listed twice"),
                ));
            }
        }
        Ok(())
    }
}

/// Whether a pull request carries a label by name.
fn has_label(pr: &GiteaPullRequest, label: &str) -> bool {
    pr.labels.iter().any(|known| known.name == label)
}

/// The base coordinates of a pull request as a reference-like
/// triple: owner, repo, branch. A base repo the server did
/// not name is a server error: grouping cannot judge where
/// the pull request lands without it.
fn base_coords(
    pr: &GiteaPullRequest,
    reference: &StagingPrRef,
) -> Result<(String, String, String), GeectlError> {
    let repo = pr.base.repo.as_ref().ok_or_else(|| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!("pull request {reference} names no base repo"),
        )
    })?;
    let (owner, name) = repo.full_name.split_once('/').ok_or_else(|| {
        GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "unexpected Gitea pull-request response: base repo {:?} is not owner/repo",
                repo.full_name
            ),
        )
    })?;
    // The coords ride into clone URLs and fetch/push
    // refspecs: a base repo that is not one owner/repo pair,
    // or a base branch carrying refspec syntax, refuses here
    // rather than at the git command that would read it.
    validate_gitea_name(owner, "base owner")?;
    validate_gitea_name(name, "base repo")?;
    validate_git_branch_name(&pr.base.branch)?;
    Ok((owner.to_string(), name.to_string(), pr.base.branch.clone()))
}

/// One Gitea pull request as JSON: the typed fields the
/// staging leaves report.
pub(crate) fn gitea_pr_json(pr: &GiteaPullRequest) -> serde_json::Value {
    serde_json::json!({
        "number": pr.number,
        "title": pr.title,
        "body": pr.body,
        "state": pr.state,
        "draft": pr.draft,
        "merged": pr.merged,
        "mergeable": pr.mergeable,
        "user": pr.user.login,
        "labels": pr.labels.iter().map(|label| label.name.clone()).collect::<Vec<_>>(),
        "html_url": pr.html_url,
        "created_at": pr.created_at,
        "updated_at": pr.updated_at,
        "allow_maintainer_edit": pr.allow_maintainer_edit,
        "merge_base": pr.merge_base,
        "head": {
            "label": pr.head.label,
            "ref": pr.head.branch,
            "sha": pr.head.sha,
            "repo": pr.head.repo.as_ref().map(|repo| repo.full_name.clone()),
        },
        "base": {
            "label": pr.base.label,
            "ref": pr.base.branch,
            "sha": pr.base.sha,
            "repo": pr.base.repo.as_ref().map(|repo| repo.full_name.clone()),
        },
    })
}

impl GiteaClient<'_> {
    /// Search staging project pull requests in a repo: the
    /// open pull requests carrying the staging label, filtered
    /// by target branch and by the review state of every
    /// referenced package pull request. A project pull request
    /// with no `PR:` references is skipped and named in the
    /// result, never silently dropped. A staging label the
    /// repo does not carry is an invalid input naming it.
    pub fn staging_search(
        &self,
        owner: &str,
        repo: &str,
        options: &StagingSearchOptions,
    ) -> Result<StagingSearchResult, GeectlError> {
        validate_gitea_name(owner, "owner")?;
        validate_gitea_name(repo, "repo")?;
        for branch in &options.target_branches {
            validate_git_branch_name(branch)?;
        }
        let mut prs = self.pr_list_by_label(
            owner,
            repo,
            GiteaPullRequestState::Open,
            options.staging_type.label(),
        )?;
        prs.sort_by_key(|pr| pr.number);
        let mut entries = Vec::new();
        let mut skipped = Vec::new();
        for pr in prs {
            if !options.target_branches.is_empty()
                && !options.target_branches.contains(&pr.base.branch)
            {
                continue;
            }
            let reference = StagingPrRef {
                owner: owner.to_string(),
                repo: repo.to_string(),
                number: pr.number,
            };
            let references =
                parse_pr_references(pr.body.as_deref().unwrap_or(""), self.base_url())?;
            if references.is_empty() {
                skipped.push(reference);
                continue;
            }
            if options.package_review_state == PackageReviewState::Approved {
                let mut approved = true;
                for package in &references {
                    // The approval must pin the package's
                    // current head, so the package pull
                    // request itself is read for that head —
                    // and for its lifecycle: an approval on a
                    // closed, merged, or draft package pull
                    // request is stale like one on a moved
                    // head, because that pull request can no
                    // longer land as approved.
                    let package_pr = self.pr_get(&package.owner, &package.repo, package.number)?;
                    if package_pr.state != "open" || package_pr.draft || package_pr.merged {
                        approved = false;
                        break;
                    }
                    let reviews = self.pr_reviews(&package.owner, &package.repo, package.number)?;
                    if !reviews_approved(&reviews, &package_pr.head.sha) {
                        approved = false;
                        break;
                    }
                }
                if !approved {
                    continue;
                }
            }
            entries.push(StagingSearchEntry { pr, references });
        }
        Ok(StagingSearchResult { entries, skipped })
    }

    /// Group staging project pull requests into one target:
    /// move their `PR:` references into the target, label the
    /// target in-progress, and close the grouped sources.
    /// Without a target, a new one is created on a group
    /// branch in the target repo (when the token owner can
    /// push there) or in a fork of it. DryRun-guarded: the
    /// guard runs before any read, and the result is `None`
    /// in dry-run.
    pub fn staging_group(
        &self,
        options: &StagingGroupOptions,
        dry_run: &DryRun,
    ) -> Result<Option<StagingGroupResult>, GeectlError> {
        options.validate()?;
        if !dry_run.allow(&options.plan()) {
            return Ok(None);
        }
        let live = DryRun::new(false);
        let sources = self.group_sources(options)?;
        let (target_owner, target_repo, target_branch, references) =
            self.group_references(&sources)?;
        let title = options
            .title
            .clone()
            .unwrap_or_else(|| group_title(&references));
        let mut warnings = Vec::new();
        let (target, created) = match &options.target {
            Some(target_ref) => {
                let target = self.group_into_existing(
                    target_ref,
                    &target_owner,
                    &target_repo,
                    &target_branch,
                    &references,
                    &mut warnings,
                )?;
                (target, false)
            }
            None => {
                let target = self.group_into_new(
                    options,
                    &target_owner,
                    &target_repo,
                    &target_branch,
                    &title,
                    &references,
                )?;
                (target, true)
            }
        };
        // Verify the target still stands discoverable before
        // closing any source: open, carrying every grouped
        // reference, and carrying a staging label. A target
        // that lost any of those would drop the grouped
        // packages from staging discovery once the sources
        // close, so the sources stay open with a warning.
        let target_ref = match &options.target {
            Some(target_ref) => target_ref.clone(),
            None => StagingPrRef {
                owner: target_owner.clone(),
                repo: target_repo.clone(),
                number: target.number,
            },
        };
        let target_discoverable =
            match self.pr_get(&target_ref.owner, &target_ref.repo, target_ref.number) {
                Ok(fresh) => {
                    let labelled = has_label(&fresh, STAGING_BACKLOG_LABEL)
                        || has_label(&fresh, STAGING_IN_PROGRESS_LABEL);
                    let carries =
                        parse_pr_references(fresh.body.as_deref().unwrap_or(""), self.base_url())
                            .is_ok_and(|refs| {
                                references
                                    .iter()
                                    .all(|known| refs.iter().any(|found| found.same(known)))
                            });
                    fresh.state == "open" && labelled && carries
                }
                Err(_) => false,
            };
        if !target_discoverable {
            warnings.push(format!(
                "target pull request {target_ref} is not discoverable as a staging group (closed, unlabelled, or missing grouped references); leaving the grouped sources open"
            ));
            return Ok(Some(StagingGroupResult {
                target,
                created,
                grouped: sources
                    .iter()
                    .map(|(reference, _)| reference.clone())
                    .collect(),
                references,
                closed: Vec::new(),
                warnings,
            }));
        }
        // Close the grouped sources. A source that cannot be
        // closed is named in the warnings: the grouping stands,
        // and the caller sees what is left open.
        let mut closed = Vec::new();
        for (reference, pr) in &sources {
            // Re-read the source before closing it: its body
            // was fetched before the target was grouped, and
            // a reference added since was not grouped.
            // Closing would drop that package from staging
            // discovery, so such a source stays open with a
            // warning, unstripped. The same holds for a
            // source that closed, lost its backlog label, or
            // whose fresh body cannot be read.
            let grouped_refs =
                parse_pr_references(pr.body.as_deref().unwrap_or(""), self.base_url())?;
            let fresh = match self.pr_get(&reference.owner, &reference.repo, reference.number) {
                Ok(fresh) => fresh,
                Err(err) => {
                    warnings.push(format!(
                        "unable to re-read pull request {reference} before closing it: {err}"
                    ));
                    continue;
                }
            };
            if fresh.state != "open" || !has_label(&fresh, STAGING_BACKLOG_LABEL) {
                warnings.push(format!(
                    "pull request {reference} changed while grouping (state {:?}); leaving it as it stands",
                    fresh.state
                ));
                continue;
            }
            let fresh_refs =
                match parse_pr_references(fresh.body.as_deref().unwrap_or(""), self.base_url()) {
                    Ok(refs) => refs,
                    Err(err) => {
                        warnings.push(format!("unable to close pull request {reference}: {err}"));
                        continue;
                    }
                };
            let ungrouped: Vec<String> = fresh_refs
                .iter()
                .filter(|known| !grouped_refs.iter().any(|grouped| grouped.same(known)))
                .map(|known| known.to_string())
                .collect();
            if !ungrouped.is_empty() {
                warnings.push(format!(
                    "pull request {reference} gained PR: references that were not grouped ({}); leaving it open",
                    ungrouped.join(", ")
                ));
                continue;
            }
            if options.remove_pr_references {
                let body = remove_pr_references(
                    fresh.body.as_deref().unwrap_or(""),
                    &grouped_refs,
                    self.base_url(),
                );
                let edit = PrEditOptions {
                    body: Some(body),
                    ..Default::default()
                };
                if let Err(err) = self.pr_edit_options(
                    &reference.owner,
                    &reference.repo,
                    reference.number,
                    &edit,
                    &live,
                ) {
                    warnings.push(format!(
                        "unable to remove PR: references from pull request {reference}: {err}"
                    ));
                    continue;
                }
            }
            match self.pr_close(&reference.owner, &reference.repo, reference.number, &live) {
                Ok(_) => closed.push(reference.clone()),
                Err(err) => {
                    warnings.push(format!("unable to close pull request {reference}: {err}"))
                }
            }
        }
        Ok(Some(StagingGroupResult {
            target,
            created,
            grouped: sources
                .iter()
                .map(|(reference, _)| reference.clone())
                .collect(),
            references,
            closed,
            warnings,
        }))
    }

    /// Resolve the source pull requests of a grouping: the
    /// named ones, or the open backlog pull requests in the
    /// target repo whose head owner is a source owner. The
    /// target itself is never a source.
    fn group_sources(
        &self,
        options: &StagingGroupOptions,
    ) -> Result<Vec<(StagingPrRef, GiteaPullRequest)>, GeectlError> {
        if !options.sources.is_empty() {
            let mut sources = Vec::with_capacity(options.sources.len());
            for reference in &options.sources {
                let pr = self.pr_get(&reference.owner, &reference.repo, reference.number)?;
                sources.push((reference.clone(), pr));
            }
            return Ok(sources);
        }
        let (owner, repo) = options.target_repo.as_ref().expect("validated");
        let mut prs = self.pr_list_by_label(
            owner,
            repo,
            GiteaPullRequestState::Open,
            STAGING_BACKLOG_LABEL,
        )?;
        prs.sort_by_key(|pr| pr.number);
        let mut sources = Vec::new();
        for pr in prs {
            let head_owner = pr
                .head
                .repo
                .as_ref()
                .and_then(|repo| {
                    repo.full_name
                        .split_once('/')
                        .map(|(owner, _)| owner.to_string())
                })
                .unwrap_or_default();
            if !options
                .source_owners
                .iter()
                .any(|known| known.eq_ignore_ascii_case(&head_owner))
            {
                continue;
            }
            let reference = StagingPrRef {
                owner: owner.clone(),
                repo: repo.clone(),
                number: pr.number,
            };
            if options
                .target
                .as_ref()
                .is_some_and(|target| target.same(&reference))
            {
                continue;
            }
            sources.push((reference, pr));
        }
        if sources.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "no open backlog pull requests in {owner}/{repo} from {}",
                    options.source_owners.join(", ")
                ),
            ));
        }
        Ok(sources)
    }

    /// Judge the sources of a grouping and collect their
    /// references: every source open, backlog-labelled, and
    /// targeting the same base repo and branch, and every
    /// source carrying `PR:` references. Returns the base
    /// coordinates and the deduplicated, sorted references.
    fn group_references(
        &self,
        sources: &[(StagingPrRef, GiteaPullRequest)],
    ) -> Result<(String, String, String, Vec<StagingPrRef>), GeectlError> {
        let mut base: Option<(String, String, String)> = None;
        let mut references: Vec<StagingPrRef> = Vec::new();
        for (reference, pr) in sources {
            if pr.state != "open" {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "pull request {reference} is not open (the state is {:?})",
                        pr.state
                    ),
                ));
            }
            if !has_label(pr, STAGING_BACKLOG_LABEL) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "pull request {reference} is missing the {STAGING_BACKLOG_LABEL:?} label"
                    ),
                ));
            }
            let coords = base_coords(pr, reference)?;
            match &base {
                None => base = Some(coords),
                Some((owner, repo, branch)) => {
                    if !owner.eq_ignore_ascii_case(&coords.0)
                        || !repo.eq_ignore_ascii_case(&coords.1)
                        || branch != &coords.2
                    {
                        return Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            format!(
                                "pull request {reference} targets {}/{} branch {}, not {owner}/{repo} branch {branch}: grouped pull requests must share one target",
                                coords.0, coords.1, coords.2
                            ),
                        ));
                    }
                }
            }
            let refs = parse_pr_references(pr.body.as_deref().unwrap_or(""), self.base_url())?;
            if refs.is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "pull request {reference} carries no PR: references: grouping it would close it and lose its packages"
                    ),
                ));
            }
            for reference in refs {
                if !references.iter().any(|known| known.same(&reference)) {
                    references.push(reference);
                }
            }
        }
        references.sort();
        let (owner, repo, branch) = base.expect("sources is non-empty");
        Ok((owner, repo, branch, references))
    }

    /// Group into an existing target: extend its `PR:`
    /// references, allow maintainer edits so the staging bot
    /// can push the grouped packages, and move its label from
    /// backlog to in-progress. Label failures are warnings.
    fn group_into_existing(
        &self,
        target_ref: &StagingPrRef,
        target_owner: &str,
        target_repo: &str,
        target_branch: &str,
        references: &[StagingPrRef],
        warnings: &mut Vec<String>,
    ) -> Result<GiteaPullRequest, GeectlError> {
        let live = DryRun::new(false);
        let check_target = |target: &GiteaPullRequest| -> Result<(), GeectlError> {
            if target.state != "open" {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "target pull request {target_ref} is not open (the state is {:?})",
                        target.state
                    ),
                ));
            }
            let coords = base_coords(target, target_ref)?;
            if !coords.0.eq_ignore_ascii_case(target_owner)
                || !coords.1.eq_ignore_ascii_case(target_repo)
                || coords.2 != target_branch
            {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "target pull request {target_ref} targets {}/{} branch {}, not {target_owner}/{target_repo} branch {target_branch}",
                        coords.0, coords.1, coords.2
                    ),
                ));
            }
            Ok(())
        };
        let target = self.pr_get(&target_ref.owner, &target_ref.repo, target_ref.number)?;
        check_target(&target)?;
        // Re-read the target before editing it: a reference
        // added since the first read must survive the PATCH,
        // which is built from the fresh body.
        let target = self.pr_get(&target_ref.owner, &target_ref.repo, target_ref.number)?;
        check_target(&target)?;
        let body = add_pr_references(
            target.body.as_deref().unwrap_or(""),
            references,
            self.base_url(),
        )?;
        let edit = PrEditOptions {
            body: Some(body),
            allow_maintainer_edit: Some(true),
            ..Default::default()
        };
        let target = self
            .pr_edit_options(
                &target_ref.owner,
                &target_ref.repo,
                target_ref.number,
                &edit,
                &live,
            )?
            .expect("live edit returns the pull request");
        // Backlog is removed only once In Progress stands:
        // removing it after a failed add would leave the
        // target carrying neither staging label.
        let mut in_progress = has_label(&target, STAGING_IN_PROGRESS_LABEL);
        if let Err(err) = self.pr_labels_add(
            &target_ref.owner,
            &target_ref.repo,
            target_ref.number,
            &[STAGING_IN_PROGRESS_LABEL.to_string()],
            &live,
        ) {
            warnings.push(format!(
                "unable to add the {STAGING_IN_PROGRESS_LABEL:?} label to pull request {target_ref}: {err}"
            ));
        } else {
            in_progress = true;
        }
        if in_progress
            && has_label(&target, STAGING_BACKLOG_LABEL)
            && let Err(err) = self.pr_labels_remove(
                &target_ref.owner,
                &target_ref.repo,
                target_ref.number,
                &[STAGING_BACKLOG_LABEL.to_string()],
                &live,
            )
        {
            warnings.push(format!(
                "unable to remove the {STAGING_BACKLOG_LABEL:?} label from pull request {target_ref}: {err}"
            ));
        }
        // Re-read so the result carries the label state the
        // grouping left, not the state before it.
        match self.pr_get(&target_ref.owner, &target_ref.repo, target_ref.number) {
            Ok(target) => Ok(target),
            Err(err) => {
                warnings.push(format!(
                    "unable to re-read pull request {target_ref} after grouping: {err}"
                ));
                Ok(target)
            }
        }
    }

    /// Group into a new target: cut the group branch at the
    /// target branch (in the target repo when pushable, else
    /// in a fork) and open the target pull request on it,
    /// labelled in-progress with maintainer edits allowed. A
    /// group branch already standing at the target branch
    /// head is reused: a grouping that cut the branch and
    /// then failed creating the pull request retries on the
    /// same branch instead of refusing it as existing. A
    /// branch at any other commit is a genuine conflict and
    /// refuses.
    fn group_into_new(
        &self,
        options: &StagingGroupOptions,
        target_owner: &str,
        target_repo: &str,
        target_branch: &str,
        title: &str,
        references: &[StagingPrRef],
    ) -> Result<GiteaPullRequest, GeectlError> {
        let live = DryRun::new(false);
        let branch = options
            .fork_branch
            .clone()
            .unwrap_or_else(|| default_group_branch(target_branch));
        validate_git_branch_name(&branch)?;
        let repo = self.repo_get(target_owner, target_repo)?;
        let can_push = repo
            .permissions
            .as_ref()
            .is_some_and(|permissions| permissions.push);
        let head = if can_push && options.fork_owner.is_none() {
            self.ensure_group_branch(target_owner, target_repo, &branch, target_branch)?;
            branch.clone()
        } else {
            let fork_owner = match &options.fork_owner {
                Some(owner) => owner.clone(),
                None => self.whoami()?.login,
            };
            let fork = self.find_fork(target_owner, target_repo, &fork_owner)?;
            self.push_group_branch(
                &fork,
                target_owner,
                target_repo,
                target_branch,
                &branch,
                options.force,
            )?;
            format!("{fork_owner}:{branch}")
        };
        let body = add_pr_references("", references, self.base_url())?;
        let mut create = PrCreateOptions::new(&head, target_branch, title)?;
        create.body = Some(body);
        create.labels = vec![STAGING_IN_PROGRESS_LABEL.to_string()];
        create.allow_maintainer_edit = true;
        let target = self
            .pr_create(target_owner, target_repo, &create, &live)
            .map_err(|err| {
                GeectlError::new(
                    err.kind(),
                    format!(
                        "group branch {branch} was pushed as {head}, but creating the target pull request failed: {err}"
                    ),
                )
            })?
            .expect("live create returns the pull request");
        Ok(target)
    }

    /// Cut the group `branch` at the `target_branch` head in
    /// the target repo, or reuse it when it already stands
    /// exactly there — the retry of a grouping whose branch
    /// cut landed but whose pull-request create failed. A
    /// branch at another commit refuses: reusing it would
    /// group onto commits nobody asked for.
    fn ensure_group_branch(
        &self,
        target_owner: &str,
        target_repo: &str,
        branch: &str,
        target_branch: &str,
    ) -> Result<(), GeectlError> {
        validate_git_branch_name(branch)?;
        validate_git_branch_name(target_branch)?;
        let live = DryRun::new(false);
        match self.branch_get(target_owner, target_repo, branch) {
            Ok(existing) => {
                let target_head = self
                    .branch_get(target_owner, target_repo, target_branch)?
                    .commit
                    .id;
                if existing.commit.id.eq_ignore_ascii_case(&target_head) {
                    Ok(())
                } else {
                    Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "Gitea branch {branch} already exists on {target_owner}/{target_repo} at {}, not at the {target_branch} head {target_head}; delete it, or pick another branch name",
                            existing.commit.id
                        ),
                    ))
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                self.branch_create(
                    target_owner,
                    target_repo,
                    branch,
                    Some(target_branch),
                    &live,
                )?;
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// Find `fork_owner`'s fork of a repo. A missing fork is
    /// an invalid input naming the remedy: grouping never
    /// creates a fork implicitly.
    fn find_fork(
        &self,
        owner: &str,
        repo: &str,
        fork_owner: &str,
    ) -> Result<(String, String), GeectlError> {
        let forks = self.repo_forks(owner, repo)?;
        for fork in forks {
            if fork.owner.login.eq_ignore_ascii_case(fork_owner) {
                return Ok((fork.owner.login.clone(), fork.name.clone()));
            }
        }
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "cannot find a fork of {owner}/{repo} for user {fork_owner}: fork it first (gitea repo-fork), or pass --fork-owner naming an existing fork"
            ),
        ))
    }

    /// Push the group branch to a fork at the target branch's
    /// head: clone the fork, fetch the target branch from the
    /// target repo, and push it under the group branch name.
    /// The fork's own copy of the target branch may be stale,
    /// so the branch is cut from the target repo's head, never
    /// from the fork's.
    fn push_group_branch(
        &self,
        fork: &(String, String),
        target_owner: &str,
        target_repo: &str,
        target_branch: &str,
        branch: &str,
        force: bool,
    ) -> Result<(), GeectlError> {
        // Both branches are interpolated into refspecs below.
        validate_git_branch_name(branch)?;
        validate_git_branch_name(target_branch)?;
        let scratch = crate::env::scratch_dir_with_prefix("geectl-staging-").map_err(|e| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("failed to create a scratch directory: {e}"),
            )
        })?;
        let dir = scratch.path().join("fork");
        let auth = self.git_auth();
        clone_repo(&self.repo_url(&fork.0, &fork.1), None, &dir, Some(&auth))?;
        git(
            &dir,
            "remote",
            &["add", "upstream", &self.repo_url(target_owner, target_repo)],
        )?;
        let fetch_refspec =
            format!("+refs/heads/{target_branch}:refs/remotes/upstream/{target_branch}");
        git_network(&dir, "fetch", &["upstream", &fetch_refspec], Some(&auth))?;
        let push_refspec = format!("refs/remotes/upstream/{target_branch}:refs/heads/{branch}");
        let mut args: Vec<&str> = Vec::new();
        if force {
            args.push("--force");
        }
        args.push("origin");
        args.push(&push_refspec);
        git_network(&dir, "push", &args, Some(&auth))?;
        Ok(())
    }

    /// The canonical clone URL of a repo on this instance,
    /// built from the configured base: a server-supplied clone
    /// URL naming another host never receives the token.
    pub(crate) fn repo_url(&self, owner: &str, repo: &str) -> String {
        build_url(self.base_url(), &[owner, &format!("{repo}.git")], &[])
    }

    /// Remove package pull requests from a staging project
    /// pull request: revert or drop their submodules in the
    /// target's head branch, push, and drop their `PR:`
    /// references from the target body. DryRun-guarded: the
    /// guard runs before any read, and the result is `None`
    /// in dry-run. A removal whose push landed but whose
    /// body edit failed retries cleanly: the pushed removal
    /// commit is verified in the head history and only the
    /// body edit (and any closing) runs again, with no
    /// second push. The same recovery covers a body edit
    /// that landed but whose answer was lost, so the body no
    /// longer names the package. A package with no submodule
    /// and no verified removal commit refuses, as does a
    /// package the body does not name whose submodule still
    /// stands.
    pub fn staging_remove(
        &self,
        options: &StagingRemoveOptions,
        dry_run: &DryRun,
    ) -> Result<Option<StagingRemoveResult>, GeectlError> {
        options.validate()?;
        let plan = format!(
            "remove package pull requests {} from staging pull request {}",
            options
                .remove
                .iter()
                .map(|reference| reference.to_string())
                .collect::<Vec<_>>()
                .join(", "),
            options.target
        );
        if !dry_run.allow(&plan) {
            return Ok(None);
        }
        let live = DryRun::new(false);
        let target_ref = &options.target;
        let target = self.pr_get(&target_ref.owner, &target_ref.repo, target_ref.number)?;
        if target.state != "open" {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "target pull request {target_ref} is not open (the state is {:?})",
                    target.state
                ),
            ));
        }
        let body_refs = parse_pr_references(target.body.as_deref().unwrap_or(""), self.base_url())?;
        // References the body no longer names are not refused
        // here: they are the retry of a removal whose body
        // edit already landed. The git half verifies the
        // pushed removal commit for each of them and refuses
        // the ones it cannot verify.
        let unreferenced: Vec<StagingPrRef> = options
            .remove
            .iter()
            .filter(|reference| !body_refs.iter().any(|known| known.same(reference)))
            .cloned()
            .collect();
        for reference in &options.remove {
            // The removed pull requests must exist: a reference
            // naming nothing is a stale body, not a removal.
            self.pr_get(&reference.owner, &reference.repo, reference.number)?;
        }
        let commit = self.remove_submodules(&target, target_ref, &options.remove, &unreferenced)?;
        // Re-read the target after the clone and push: a
        // reference or note added during that interval must
        // survive the body edit. A target that closed or
        // whose head moved past the removal commit is a
        // recoverable conflict — the removal stands pushed
        // and a retry verifies it — never a stale PATCH.
        let fresh = self
            .pr_get(&target_ref.owner, &target_ref.repo, target_ref.number)
            .map_err(|err| {
                GeectlError::new(
                    err.kind(),
                    format!(
                        "removal commit {commit} stands on the head branch of {target_ref}, but re-reading it before updating its body failed: {err}; retry the removal"
                    ),
                )
            })?;
        // The fresh head must name the removal commit
        // itself. A head still naming the pre-push commit
        // proves nothing about the branch — the instance may
        // be lagging behind a concurrent re-stage push just
        // as well as behind the removal — so it is the same
        // recoverable conflict as any other head: the body
        // edit and the closing wait for a retry that reads
        // the removal commit as the head.
        if fresh.state != "open" || !fresh.head.sha.eq_ignore_ascii_case(&commit) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "removal commit {commit} stands on the head branch of {target_ref}, but the pull request changed while removing (state {:?}, head {}); re-check it before retrying the removal",
                    fresh.state, fresh.head.sha
                ),
            ));
        }
        let body = remove_pr_references(
            fresh.body.as_deref().unwrap_or(""),
            &options.remove,
            self.base_url(),
        );
        let edit = PrEditOptions {
            body: Some(body),
            ..Default::default()
        };
        let target = self
            .pr_edit_options(&target_ref.owner, &target_ref.repo, target_ref.number, &edit, &live)
            .map_err(|err| {
                GeectlError::new(
                    err.kind(),
                    format!(
                        "pushed commit {commit} to the head branch of {target_ref}, but updating its body failed: {err}"
                    ),
                )
            })?
            .expect("live edit returns the pull request");
        let mut closed = Vec::new();
        let mut warnings = Vec::new();
        if options.close_removed {
            // Re-read the target before closing anything: a
            // package re-staged after the body edit — named
            // in the body again, or standing on a head past
            // the removal commit — stays open.
            let (restaged, named_in_body): (Vec<StagingPrRef>, bool) = match self.pr_get(
                &target_ref.owner,
                &target_ref.repo,
                target_ref.number,
            ) {
                Ok(fresh) if fresh.head.sha.eq_ignore_ascii_case(&commit) => {
                    match parse_pr_references(fresh.body.as_deref().unwrap_or(""), self.base_url())
                    {
                        Ok(refs) => (
                            options
                                .remove
                                .iter()
                                .filter(|reference| refs.iter().any(|known| known.same(reference)))
                                .cloned()
                                .collect(),
                            true,
                        ),
                        Err(err) => {
                            warnings.push(format!(
                                "unable to re-read pull request {target_ref} before closing the removed pull requests: {err}"
                            ));
                            (options.remove.clone(), false)
                        }
                    }
                }
                Ok(fresh) => {
                    warnings.push(format!(
                        "pull request {target_ref} head moved to {} after the removal; leaving the removed pull requests open",
                        fresh.head.sha
                    ));
                    (options.remove.clone(), false)
                }
                Err(err) => {
                    warnings.push(format!(
                        "unable to re-read pull request {target_ref} before closing the removed pull requests: {err}"
                    ));
                    (options.remove.clone(), false)
                }
            };
            for reference in &options.remove {
                if restaged.iter().any(|known| known.same(reference)) {
                    if named_in_body {
                        warnings.push(format!(
                            "pull request {reference} is referenced in {target_ref} again; leaving it open"
                        ));
                    }
                    continue;
                }
                // Re-read the removed pull request before
                // closing it, like the grouping close re-reads
                // its sources: one that already merged or
                // closed is not closed by the removal, and
                // closing it again would report a merge or an
                // earlier close as a removal-close. A merge
                // landing between this read and the close is
                // refused by `edit_issue_state` on the merged
                // flag in its answer.
                let fresh = match self.pr_get(&reference.owner, &reference.repo, reference.number) {
                    Ok(fresh) => fresh,
                    Err(err) => {
                        warnings.push(format!(
                            "unable to re-read pull request {reference} before closing it: {err}"
                        ));
                        continue;
                    }
                };
                if fresh.merged {
                    warnings.push(format!(
                        "pull request {reference} is already merged; not closing it"
                    ));
                    continue;
                }
                if fresh.state == "closed" {
                    warnings.push(format!(
                        "pull request {reference} is already closed; not closing it"
                    ));
                    continue;
                }
                if fresh.state != "open" {
                    warnings.push(format!(
                        "pull request {reference} is not open (state {:?}); leaving it as it stands",
                        fresh.state
                    ));
                    continue;
                }
                match self.pr_close(&reference.owner, &reference.repo, reference.number, &live) {
                    Ok(_) => closed.push(reference.clone()),
                    Err(err) => {
                        warnings.push(format!("unable to close pull request {reference}: {err}"))
                    }
                }
            }
        }
        Ok(Some(StagingRemoveResult {
            target,
            removed: options.remove.clone(),
            closed,
            commit,
            warnings,
        }))
    }

    /// The git half of a staging removal: clone the target's
    /// head branch, revert each removed package's submodules
    /// to their base commits (or drop them when the base
    /// carries none), commit per package, and push when the head
    /// moved. A package whose submodule is already gone
    /// recovers only through a verified removal commit in
    /// the head history (see `verified_removal_commit`); the
    /// references in `unreferenced` additionally need that
    /// verification even when their submodule still stands,
    /// because the body no longer naming them is only
    /// explained by a removal that already landed. Returns
    /// the head commit, pushed or already standing.
    fn remove_submodules(
        &self,
        target: &GiteaPullRequest,
        target_ref: &StagingPrRef,
        remove: &[StagingPrRef],
        unreferenced: &[StagingPrRef],
    ) -> Result<String, GeectlError> {
        let head_repo = target.head.repo.as_ref().ok_or_else(|| {
            GeectlError::new(
                ErrorKind::NotFound,
                format!(
                    "pull request {target_ref} has no head repo: the fork it came from was deleted"
                ),
            )
        })?;
        let (head_owner, head_name) = head_repo.full_name.split_once('/').ok_or_else(|| {
            GeectlError::new(
                ErrorKind::ServerError,
                format!(
                    "unexpected Gitea pull-request response: head repo {:?} is not owner/repo",
                    head_repo.full_name
                ),
            )
        })?;
        validate_gitea_name(head_owner, "head owner")?;
        validate_gitea_name(head_name, "head repo")?;
        validate_git_branch_name(&target.head.branch)?;
        let (base_owner, base_repo, base_branch) = base_coords(target, target_ref)?;
        let scratch = crate::env::scratch_dir_with_prefix("geectl-staging-").map_err(|e| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("failed to create a scratch directory: {e}"),
            )
        })?;
        let dir = scratch.path().join("target");
        let auth = self.git_auth();
        clone_repo(
            &self.repo_url(head_owner, head_name),
            Some(&target.head.branch),
            &dir,
            Some(&auth),
        )?;
        let cloned_head = head_sha(&dir)?;
        if !target.head.sha.is_empty() && !cloned_head.eq_ignore_ascii_case(&target.head.sha) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "pull request {target_ref} head moved from {} to {cloned_head} while removing; re-check the pull request and retry",
                    target.head.sha
                ),
            ));
        }
        // The base commit's tree decides revert versus drop,
        // so the base object must be present locally.
        git(
            &dir,
            "remote",
            &["add", "base", &self.repo_url(&base_owner, &base_repo)],
        )?;
        let fetch_refspec = format!("+refs/heads/{base_branch}:refs/remotes/base/{base_branch}");
        git_network(&dir, "fetch", &["base", &fetch_refspec], Some(&auth))?;
        let base_sha = if target.base.sha.is_empty() {
            resolve_rev(&dir, &format!("refs/remotes/base/{base_branch}"))?
                .ok_or_else(|| base_missing(target_ref))?
        } else if resolve_rev(&dir, &target.base.sha)?.is_some() {
            target.base.sha.clone()
        } else {
            // The base branch moved past the recorded base:
            // fetch the recorded commit itself.
            let _ = git_network(&dir, "fetch", &["base", &target.base.sha], Some(&auth));
            resolve_rev(&dir, &target.base.sha)?.ok_or_else(|| base_missing(target_ref))?
        };
        let submodules = read_submodules(&dir)?;
        // Resolve every removal before changing anything: a
        // package with a submodule removes it now; a package
        // without one recovers only through its verified
        // pushed removal commit. Anything else refuses the
        // whole removal, with nothing pushed.
        let mut plan: Vec<(&StagingPrRef, Vec<&Submodule>)> = Vec::with_capacity(remove.len());
        for reference in remove {
            // Every slot the package stands in: removing
            // only the first would leave the rest staged
            // with no body reference naming them.
            let slots: Vec<&Submodule> = submodules
                .iter()
                .filter(|submodule| {
                    submodule_matches(submodule, target_ref, reference, self.base_url())
                })
                .collect();
            // A path another package's slot shares cannot
            // be dropped or reverted without orphaning that
            // slot: refuse the whole removal.
            for slot in &slots {
                if let Some(other) = submodules.iter().find(|submodule| {
                    submodule.path == slot.path
                        && !submodule_matches(submodule, target_ref, reference, self.base_url())
                }) {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "submodule path {} is shared by {} and {}; removing {reference} would orphan the other slot",
                            slot.path, slot.name, other.name
                        ),
                    ));
                }
            }
            let body_names_it = !unreferenced.iter().any(|known| known.same(reference));
            match slots.is_empty() {
                false if body_names_it => plan.push((reference, slots)),
                _ => {
                    if verified_removal_commit(
                        &dir,
                        &base_sha,
                        target_ref,
                        reference,
                        self.base_url(),
                    )?
                    .is_none()
                    {
                        return Err(if body_names_it {
                            GeectlError::new(
                                ErrorKind::InvalidInput,
                                format!(
                                    "unable to find a submodule for pull request {reference} in {target_ref}"
                                ),
                            )
                        } else {
                            GeectlError::new(
                                ErrorKind::InvalidInput,
                                format!(
                                    "the following pull requests are not referenced in the project pull request: {reference}"
                                ),
                            )
                        });
                    }
                    plan.push((reference, Vec::new()));
                }
            }
        }
        let base_submodules = read_submodules_at(&dir, &base_sha)?;
        // Two references to one package share its slots:
        // the first removes them, the rest stage nothing.
        let mut removed_paths: Vec<&str> = Vec::new();
        for (reference, slots) in plan {
            if slots.is_empty() {
                continue;
            }
            for submodule in slots {
                match gitlink_at(&dir, &base_sha, &submodule.path)? {
                    Some(base_commit) => {
                        if !removed_paths.contains(&submodule.path.as_str()) {
                            removed_paths.push(&submodule.path);
                            let cacheinfo = format!("160000,{base_commit},{}", submodule.path);
                            git(&dir, "update-index", &["--cacheinfo", &cacheinfo])?;
                        }
                        // The section reconciles to the base
                        // too: one the base does not record
                        // is removed, one whose URL or branch
                        // drifted is restored. Leaving either
                        // would point the reverted gitlink at
                        // the removed package.
                        reconcile_gitmodules_section(&dir, submodule, &base_submodules)?;
                    }
                    None => {
                        if removed_paths.contains(&submodule.path.as_str())
                            || gitlink_at(&dir, "HEAD", &submodule.path)?.is_none()
                        {
                            // The gitlink is already gone (a
                            // second slot at the same path, or
                            // a slot with no gitlink): only its
                            // .gitmodules section remains.
                            remove_gitmodules_section(&dir, &submodule.name)?;
                        } else {
                            removed_paths.push(&submodule.path);
                            // The path is one tree entry, not
                            // a pathspec: glob and magic
                            // characters in it match literally.
                            let literal = format!(":(literal){}", submodule.path);
                            git(&dir, "rm", &["--", &literal])?;
                            // `git rm` drops one .gitmodules
                            // section for the path; drop this
                            // slot's own as well when it is not
                            // the one git picked.
                            remove_gitmodules_section(&dir, &submodule.name)?;
                        }
                    }
                }
            }
            // `git rm` stages .gitmodules itself; the revert
            // path stages only the gitlink. Stage .gitmodules
            // either way so a removal that emptied it lands.
            // A failure with the file present, or tracked
            // but deleted, refuses before anything pushes;
            // only a repo that never carried the file has
            // nothing to stage.
            let (staged, _, stderr) = git_status(&dir, "add", &["--", ".gitmodules"])?;
            if !staged {
                let (tracked, _, _) =
                    git_status(&dir, "ls-files", &["--error-unmatch", "--", ".gitmodules"])?;
                if tracked || dir.join(".gitmodules").exists() {
                    return Err(GeectlError::new(
                        ErrorKind::InternalError,
                        format!("unable to stage .gitmodules: {}", stderr.trim()),
                    ));
                }
            }
            // A submodule already standing at its base commit
            // stages nothing: the reference drop in the body
            // is the whole removal for that package.
            let (nothing_staged, _, _) = git_status(&dir, "diff", &["--cached", "--quiet"])?;
            if !nothing_staged {
                commit_staged(&dir, &format!("Remove package pull request {reference}"))?;
            }
        }
        // Push only when the removals moved the head. A retry
        // whose removals already stand pushed — or already
        // stand at their base gitlink — pushes nothing, but
        // re-verifies the remote branch still stands at the
        // cloned head first: a head that moved since the
        // clone is not the head the removals were verified
        // against, and the body edit must not proceed on it.
        let head = head_sha(&dir)?;
        if head != cloned_head {
            let push_refspec = format!("HEAD:refs/heads/{}", target.head.branch);
            git_network(&dir, "push", &["origin", &push_refspec], Some(&auth))?;
        } else {
            let remote_ref = format!("refs/heads/{}", target.head.branch);
            let listing = git_network(&dir, "ls-remote", &["origin", &remote_ref], Some(&auth))?;
            let remote_head = listing.split_whitespace().next().unwrap_or("");
            if !remote_head.eq_ignore_ascii_case(&head) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "pull request {target_ref} head moved from {head} to {} while removing; re-check the pull request and retry",
                        if remote_head.is_empty() {
                            "a deleted branch"
                        } else {
                            remote_head
                        }
                    ),
                ));
            }
        }
        Ok(head)
    }
}

fn base_missing(target_ref: &StagingPrRef) -> GeectlError {
    GeectlError::new(
        ErrorKind::ServerError,
        format!("the base commit of pull request {target_ref} is not fetchable from its base repo"),
    )
}

/// One submodule of a project repo: its path in the tree and
/// the URL `.gitmodules` records for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Submodule {
    pub(crate) name: String,
    pub(crate) path: String,
    pub(crate) url: String,
    pub(crate) branch: Option<String>,
}

/// Whether `submodule` is the submodule of the package
/// `reference` names, judged by the owner/repo its URL
/// resolves to on the configured instance (`base_url`): the
/// same owner/repo on another host is another package.
fn submodule_matches(
    submodule: &Submodule,
    target_ref: &StagingPrRef,
    reference: &StagingPrRef,
    base_url: &str,
) -> bool {
    submodule_owner_repo(&submodule.url, target_ref, base_url).is_some_and(|(owner, repo)| {
        owner.eq_ignore_ascii_case(&reference.owner) && repo.eq_ignore_ascii_case(&reference.repo)
    })
}

/// Remove one submodule's section from `.gitmodules` in
/// `dir`. A section already gone — `git rm` dropped it, or
/// it was the last section and the file went with it — is
/// the removal already standing. Any other failure
/// refuses: stale section metadata must not survive a
/// removal silently.
fn remove_gitmodules_section(dir: &Path, name: &str) -> Result<(), GeectlError> {
    if !dir.join(".gitmodules").exists() {
        return Ok(());
    }
    let section = format!("submodule.{name}");
    let (removed, _, stderr) = git_status(
        dir,
        "config",
        &["-f", ".gitmodules", "--remove-section", &section],
    )?;
    if removed {
        return delete_empty_gitmodules(dir);
    }
    // Tolerate only a section that is actually absent:
    // no key under it remains in the file.
    let (listed, stdout, list_stderr) =
        git_status(dir, "config", &["-f", ".gitmodules", "--list", "--null"])?;
    if !listed {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("unable to parse .gitmodules: {}", list_stderr.trim()),
        ));
    }
    // Compare the section before each key's last dot to
    // the exact section name: a prefix match would
    // mistake a dotted sibling (`systemd.old`) for the
    // target (`systemd`) and abort a valid removal.
    if config_list_keys(&stdout).any(|key| {
        key.rsplit_once('.')
            .is_some_and(|(owner, _)| owner == section)
    }) {
        return Err(GeectlError::new(
            ErrorKind::InternalError,
            format!(
                "unable to remove .gitmodules section {section}: {}",
                stderr.trim()
            ),
        ));
    }
    // `git rm` dropping the last section leaves the same
    // empty file the success path deletes.
    delete_empty_gitmodules(dir)
}

/// Delete `.gitmodules` in `dir` when it stands empty:
/// the last section leaving must not push an empty file
/// the base did not carry.
fn delete_empty_gitmodules(dir: &Path) -> Result<(), GeectlError> {
    let path = dir.join(".gitmodules");
    if std::fs::metadata(&path).is_ok_and(|meta| meta.len() == 0) {
        std::fs::remove_file(&path).map_err(|e| {
            GeectlError::new(
                ErrorKind::InternalError,
                format!("unable to delete empty .gitmodules: {e}"),
            )
        })?;
    }
    Ok(())
}

/// The keys in `git config --list --null` output. A
/// valueless entry carries no newline: the whole entry
/// is its key.
fn config_list_keys(list: &str) -> impl Iterator<Item = &str> {
    list.split('\0')
        .filter(|entry| !entry.is_empty())
        .map(|entry| entry.split_once('\n').map_or(entry, |(key, _)| key))
}

/// Reconcile one reverted slot's `.gitmodules` section to
/// the base: remove a section the base does not record for
/// the slot's name and path, restore the base URL and
/// branch on one that drifted.
fn reconcile_gitmodules_section(
    dir: &Path,
    submodule: &Submodule,
    base_submodules: &[Submodule],
) -> Result<(), GeectlError> {
    let Some(base) = base_submodules
        .iter()
        .find(|base| base.name == submodule.name && base.path == submodule.path)
    else {
        return remove_gitmodules_section(dir, &submodule.name);
    };
    if base.url != submodule.url {
        let key = format!("submodule.{}.url", submodule.name);
        git(dir, "config", &["-f", ".gitmodules", &key, &base.url])?;
    }
    if base.branch != submodule.branch {
        let key = format!("submodule.{}.branch", submodule.name);
        match &base.branch {
            Some(branch) => {
                git(dir, "config", &["-f", ".gitmodules", &key, branch])?;
            }
            None => {
                let (unset, _, stderr) =
                    git_status(dir, "config", &["-f", ".gitmodules", "--unset", &key])?;
                if !unset {
                    // Tolerate only a key already absent.
                    let (listed, stdout, _) =
                        git_status(dir, "config", &["-f", ".gitmodules", "--list", "--null"])?;
                    if !listed || config_list_keys(&stdout).any(|k| k == key) {
                        return Err(GeectlError::new(
                            ErrorKind::InternalError,
                            format!(
                                "unable to restore .gitmodules section submodule.{}: {}",
                                submodule.name,
                                stderr.trim()
                            ),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Read `.gitmodules` in `dir` through git's own config
/// parser. A repo without the file has no submodules.
fn read_submodules(dir: &Path) -> Result<Vec<Submodule>, GeectlError> {
    if !dir.join(".gitmodules").exists() {
        return Ok(Vec::new());
    }
    let (success, stdout, stderr) =
        git_status(dir, "config", &["-f", ".gitmodules", "--list", "--null"])?;
    if !success {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("unable to parse .gitmodules: {}", stderr.trim()),
        ));
    }
    parse_submodules(&stdout)
}

/// Read `.gitmodules` as `rev` records it, through git's own
/// config parser over the blob. A revision without the file
/// has no submodules.
fn read_submodules_at(dir: &Path, rev: &str) -> Result<Vec<Submodule>, GeectlError> {
    let spec = format!("{rev}:.gitmodules");
    let (exists, _, _) = git_status(dir, "cat-file", &["-e", &spec])?;
    if !exists {
        return Ok(Vec::new());
    }
    let blob = format!("--blob={spec}");
    let (success, stdout, stderr) = git_status(dir, "config", &[&blob, "--list", "--null"])?;
    if !success {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("unable to parse .gitmodules at {rev}: {}", stderr.trim()),
        ));
    }
    parse_submodules(&stdout)
}

/// Parse `git config --list --null` output over a
/// `.gitmodules` file into its submodules. A path that is
/// not a plain relative tree path refuses (see
/// `validate_submodule_path`). A section
/// carrying no complete slot refuses — a path without a
/// URL, a URL without a path, branch or extra keys
/// alone, a valueless key, an empty path or URL: it
/// names a slot no removal or verification could
/// attribute, and stale metadata must not read as
/// absent. A repeated `submodule.<name>.<key>` entry
/// refuses: two slots sharing one name collapse to the
/// last entry read, and the shadowed slot would be
/// neither removed nor verified.
fn parse_submodules(list: &str) -> Result<Vec<Submodule>, GeectlError> {
    let mut paths: BTreeMap<String, String> = BTreeMap::new();
    let mut urls: BTreeMap<String, String> = BTreeMap::new();
    let mut branches: BTreeMap<String, String> = BTreeMap::new();
    let mut sections: BTreeMap<String, ()> = BTreeMap::new();
    let incomplete = |name: &str| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "incomplete .gitmodules entry submodule.{name}: no complete path and URL slot can be verified"
            ),
        )
    };
    for entry in list.split('\0') {
        if entry.is_empty() {
            continue;
        }
        let (key, value) = match entry.split_once('\n') {
            Some((key, value)) => (key, Some(value)),
            None => (entry, None),
        };
        let Some(owner) = key.rsplit_once('.').map(|(owner, _)| owner) else {
            continue;
        };
        if owner == "submodule" {
            return Err(incomplete(""));
        }
        if !owner.starts_with("submodule.") {
            continue;
        }
        let name = &owner["submodule.".len()..];
        if name.is_empty() {
            return Err(incomplete(name));
        }
        sections.insert(name.to_string(), ());
        let Some(value) = value else {
            return Err(incomplete(name));
        };
        let map = if key.ends_with(".path") {
            &mut paths
        } else if key.ends_with(".url") {
            &mut urls
        } else if key.ends_with(".branch") {
            &mut branches
        } else {
            continue;
        };
        if value.is_empty() && !key.ends_with(".branch") {
            return Err(incomplete(name));
        }
        if key.ends_with(".path") {
            validate_submodule_path(name, value)?;
        }
        if map.insert(name.to_string(), value.to_string()).is_some() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "duplicate .gitmodules entry {key}: submodule {name} is recorded more than once, so every slot cannot be verified"
                ),
            ));
        }
    }
    let mut submodules = Vec::new();
    for name in sections.keys() {
        let (Some(path), Some(url)) = (paths.get(name), urls.get(name)) else {
            return Err(incomplete(name));
        };
        submodules.push(Submodule {
            branch: branches.get(name).cloned(),
            name: name.clone(),
            path: path.clone(),
            url: url.clone(),
        });
    }
    Ok(submodules)
}

/// The pushed removal commit for `reference`'s package in
/// the head history beyond `base_sha`, when one verifies: a
/// commit subject naming a removal of that package (any of
/// its pull requests — they share its submodules), whose
/// parent still carried the package's submodules, and whose
/// tree and the head tree carry no gitlink at any of those
/// paths any more, or only the base gitlink the removal
/// reverted to. A slot the head tree carries for the
/// package must likewise stand removed. The newest such
/// subject decides: a subject that does not verify is not
/// a recovery, and an older removal behind it does not
/// rescue it. `None` when no removal commit verifies — a
/// genuinely missing submodule.
fn verified_removal_commit(
    dir: &Path,
    base_sha: &str,
    target_ref: &StagingPrRef,
    reference: &StagingPrRef,
    base_url: &str,
) -> Result<Option<String>, GeectlError> {
    let range = format!("{base_sha}..HEAD");
    let log = git(dir, "log", &["--format=%H%x00%s", &range])?;
    for line in log.lines() {
        let Some((sha, subject)) = line.split_once('\0') else {
            continue;
        };
        let Some(named) = subject
            .strip_prefix("Remove package pull request ")
            .and_then(|rest| StagingPrRef::parse(rest.trim()).ok())
        else {
            continue;
        };
        if !named.owner.eq_ignore_ascii_case(&reference.owner)
            || !named.repo.eq_ignore_ascii_case(&reference.repo)
        {
            continue;
        }
        let Some(parent) = resolve_rev(dir, &format!("{sha}^"))? else {
            return Ok(None);
        };
        let parent_submodules = read_submodules_at(dir, &parent)?;
        let removed: Vec<&Submodule> = parent_submodules
            .iter()
            .filter(|submodule| submodule_matches(submodule, target_ref, reference, base_url))
            .collect();
        if removed.is_empty() {
            return Ok(None);
        }
        let stands_removed = |rev: &str, path: &str| -> Result<bool, GeectlError> {
            let base_gitlink = gitlink_at(dir, base_sha, path)?;
            Ok(match gitlink_at(dir, rev, path)? {
                None => true,
                Some(gitlink) => base_gitlink.as_deref() == Some(gitlink.as_str()),
            })
        };
        for submodule in &removed {
            if !stands_removed(sha, &submodule.path)? || !stands_removed("HEAD", &submodule.path)? {
                return Ok(None);
            }
        }
        // A path another package's slot shared in the
        // parent must still stand intact for that slot —
        // section and gitlink — at the removal commit and
        // the head: dropping the shared gitlink orphans
        // it, which the removal plan refuses outright.
        for other in parent_submodules.iter().filter(|other| {
            !submodule_matches(other, target_ref, reference, base_url)
                && removed.iter().any(|slot| slot.path == other.path)
        }) {
            for rev in [sha, "HEAD"] {
                let section_intact = read_submodules_at(dir, rev)?
                    .iter()
                    .any(|slot| slot == other);
                let gitlink_intact =
                    gitlink_at(dir, rev, &other.path)? == gitlink_at(dir, &parent, &other.path)?;
                if !section_intact || !gitlink_intact {
                    return Ok(None);
                }
            }
        }
        // A matching section surviving at the removal
        // commit or the head, beyond the slot the base
        // itself records, is stale metadata the removal
        // left behind, not a verified removal. A slot
        // added after the removal commit likewise stands
        // re-staged unless it too carries no gitlink beyond
        // its base one and no section beyond the base one.
        let base_submodules = read_submodules_at(dir, base_sha)?;
        let section_beyond_base = |submodule: &Submodule| {
            !base_submodules.iter().any(|base| {
                base.name == submodule.name
                    && base.path == submodule.path
                    && base.url == submodule.url
                    && base.branch == submodule.branch
            })
        };
        for rev in [sha, "HEAD"] {
            for submodule in read_submodules_at(dir, rev)?
                .iter()
                .filter(|submodule| submodule_matches(submodule, target_ref, reference, base_url))
            {
                if section_beyond_base(submodule) {
                    return Ok(None);
                }
            }
        }
        let head_submodules = read_submodules_at(dir, "HEAD")?;
        for submodule in head_submodules
            .iter()
            .filter(|submodule| submodule_matches(submodule, target_ref, reference, base_url))
        {
            if !stands_removed("HEAD", &submodule.path)? {
                return Ok(None);
            }
        }
        return Ok(Some(sha.to_string()));
    }
    Ok(None)
}

/// A submodule path must be a plain relative tree path:
/// no leading `/`, no empty, `.`, or `..` component, and no
/// control character. Anything else names no slot a removal
/// could judge — it would ride into git as a pathspec or a
/// cacheinfo path escaping the tree — so it refuses at the
/// parse, whichever `.gitmodules` carries it. Glob and
/// pathspec-magic characters are plain path characters:
/// the git commands that take the path pass it literally.
fn validate_submodule_path(name: &str, path: &str) -> Result<(), GeectlError> {
    let plain = !path.is_empty()
        && !path.chars().any(|c| c.is_control())
        && path
            .split('/')
            .all(|component| !component.is_empty() && component != "." && component != "..");
    if plain {
        Ok(())
    } else {
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid .gitmodules entry submodule.{name}: path {path:?} is not a plain relative path"
            ),
        ))
    }
}

/// The owner/repo a submodule URL names on the configured
/// instance (`base_url`), relative to the project repo the
/// `.gitmodules` lives in. Relative URLs (`../../owner/repo`)
/// resolve against the project repo's owner/repo path on
/// this instance. An absolute URL names a package here only
/// when its authority is the configured authority — userinfo
/// and the scheme's default port aside — so the same
/// owner/repo on another host is another package, never
/// this one. The scp-like form (`git@host:owner/repo`) names
/// a host only, so it matches only when the configured
/// authority carries no non-default port for it to miss. A
/// bare `owner/repo`
/// names no instance at all and resolves to nothing.
/// `None` when the URL names no owner/repo pair here.
fn submodule_owner_repo(
    url: &str,
    project: &StagingPrRef,
    base_url: &str,
) -> Option<(String, String)> {
    let url = url.trim().trim_end_matches('/');
    let url = url.strip_suffix(".git").unwrap_or(url);
    let pair = |owner: &str, repo: &str| -> Option<(String, String)> {
        validate_gitea_name(owner, "owner").ok()?;
        validate_gitea_name(repo, "repo").ok()?;
        Some((owner.to_string(), repo.to_string()))
    };
    let path_pair = |path: &str| -> Option<(String, String)> {
        let mut parts = path.trim_start_matches('/').split('/');
        let owner = parts.next()?;
        let repo = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        pair(owner, repo)
    };
    if url.starts_with("./") || url.starts_with("../") {
        // Relative to the project repo: start from its
        // owner/repo segments and apply the relative path.
        let mut segments: Vec<&str> = vec![&project.owner, &project.repo];
        for part in url.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    segments.pop()?;
                }
                part => segments.push(part),
            }
        }
        if segments.len() != 2 {
            return None;
        }
        return pair(segments[0], segments[1]);
    }
    // The configured authority, normalised the same way the
    // candidate's is: userinfo and the default port do not
    // name another instance, a non-default port does.
    let (base_scheme, base_authority) = match base_url.trim_end_matches('/').split_once("://") {
        Some((scheme, rest)) => (
            scheme.to_ascii_lowercase(),
            rest.split('/').next().unwrap_or(""),
        ),
        None => (String::new(), base_url.trim_end_matches('/')),
    };
    let expected = normalize_authority(base_authority, &base_scheme);
    if let Some((scheme, rest)) = url.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        let scheme = scheme.strip_prefix("git+").unwrap_or(&scheme);
        if !matches!(scheme, "http" | "https" | "git" | "ssh") {
            return None;
        }
        let (authority, path) = rest.split_once('/')?;
        // A `?` or `#` before the slash ends the authority:
        // the text after it is query/fragment, not userinfo
        // or path, so `github.com#@src.opensuse.org/...`
        // and `src.opensuse.org#frag/...` name no package
        // here however the pieces line up.
        if authority.is_empty()
            || authority
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '\\' || c == '?' || c == '#')
        {
            return None;
        }
        if !normalize_authority(authority, scheme).eq_ignore_ascii_case(&expected) {
            return None;
        }
        return path_pair(path);
    }
    // The scp-like form: `[user@]host:path`. A colon after a
    // slash is path text, not this form. It names a host
    // only, so a configured authority carrying a
    // non-default port — a different instance on the same
    // host, which the absolute forms must spell — is never
    // matched by it.
    let expected_has_port = match expected.strip_prefix('[') {
        Some(bracketed) => bracketed
            .split_once(']')
            .is_some_and(|(_inside, rest)| rest.starts_with(':')),
        None => expected.contains(':'),
    };
    if expected_has_port {
        return None;
    }
    let (host, path) = url.split_once(':')?;
    if host.is_empty() || host.contains('/') {
        return None;
    }
    let host = host.rsplit('@').next().unwrap_or(host);
    let expected_host = match expected.strip_prefix('[') {
        Some(bracketed) => bracketed
            .split_once(']')
            .map_or(expected.as_str(), |(inside, _)| inside),
        None => expected.split(':').next().unwrap_or(""),
    };
    let host = host
        .strip_prefix('[')
        .and_then(|bracketed| bracketed.strip_suffix(']'))
        .unwrap_or(host);
    if !host.eq_ignore_ascii_case(expected_host) {
        return None;
    }
    path_pair(path)
}

/// The submodule commit the tree at `rev` records at
/// `path`, when it carries a gitlink there. The path goes
/// to `ls-tree` as a `:(literal)` pathspec — glob and magic
/// characters in it match that one entry — and the returned
/// entry's path must be the probed path exactly, so a
/// directory prefix listing its children never stands in
/// for the slot. `-z` carries the name raw, unquoted.
fn gitlink_at(dir: &Path, rev: &str, path: &str) -> Result<Option<String>, GeectlError> {
    let literal = format!(":(literal){path}");
    let out = git(dir, "ls-tree", &["-z", rev, "--", &literal])?;
    for entry in out.split('\0').filter(|entry| !entry.is_empty()) {
        // `<mode> <type> <sha>\t<path>`
        let Some((meta, name)) = entry.split_once('\t') else {
            continue;
        };
        if name != path {
            continue;
        }
        let mut fields = meta.split_whitespace();
        let mode = fields.next().unwrap_or("");
        let _kind = fields.next().unwrap_or("");
        let sha = fields.next().unwrap_or("");
        return Ok((mode == "160000" && !sha.is_empty()).then(|| sha.to_string()));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Credentials;
    use crate::gitea::GiteaOwner;
    use crate::obs::test_support::{FakeHttp, HttpBackendServer, TestTempDir};

    const BASE: &str = "https://src.opensuse.org";

    fn client<'a>(http: &'a dyn crate::http::HttpClient) -> GiteaClient<'a> {
        GiteaClient::with_base(
            http,
            BASE,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap()
    }

    fn pr_json(number: u64, body: &str, labels: &[&str], head_owner: &str) -> String {
        let labels = labels
            .iter()
            .map(|label| format!(r#"{{"id": 1, "name": "{label}"}}"#))
            .collect::<Vec<_>>()
            .join(", ");
        let body = body
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        format!(
            r#"{{"number": {number}, "user": {{"login": "alice"}}, "title": "staging {number}", "body": "{body}", "labels": [{labels}], "state": "open", "draft": false, "merged": false, "mergeable": true, "allow_maintainer_edit": true, "html_url": "{BASE}/openSUSE/Factory/pulls/{number}", "updated_at": "2026-12-19T00:00:00Z", "head": {{"label": "{head_owner}:for/factory/group-1", "ref": "for/factory/group-1", "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "repo": {{"full_name": "{head_owner}/Factory"}}}}, "base": {{"label": "factory", "ref": "factory", "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "repo": {{"full_name": "openSUSE/Factory"}}}}}}"#
        )
    }

    #[test]
    fn parse_pr_references_reads_hash_bang_and_url_forms() {
        let body = "text\nPR: pool/systemd#12\nPR: pool/vim!3\nPR: https://src.opensuse.org/pool/emacs/pulls/7\nmore";
        let refs = parse_pr_references(body, BASE).unwrap();
        assert_eq!(
            refs.iter().map(|r| r.to_string()).collect::<Vec<_>>(),
            vec!["pool/systemd#12", "pool/vim#3", "pool/emacs#7"]
        );
    }

    #[test]
    fn parse_pr_references_refuses_an_unreadable_line() {
        let err = parse_pr_references("PR: not a reference", BASE).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not a reference"));
        // A URL on another instance is not a reference here.
        assert!(parse_pr_references("PR: https://example.com/pool/vim/pulls/3", BASE).is_err());
    }

    #[test]
    fn add_pr_references_inserts_after_existing_and_dedupes() {
        let refs = vec![
            StagingPrRef::parse("pool/vim#3").unwrap(),
            StagingPrRef::parse("pool/emacs#7").unwrap(),
        ];
        let body = "intro\nPR: pool/systemd#12\nPR: pool/vim#3\ntail\n";
        assert_eq!(
            add_pr_references(body, &refs, BASE).unwrap(),
            "intro\nPR: pool/systemd#12\nPR: pool/vim#3\nPR: pool/emacs#7\ntail\n"
        );
        assert_eq!(
            add_pr_references("", &refs[..1], BASE).unwrap(),
            "PR: pool/vim#3\n"
        );
        assert_eq!(
            add_pr_references("no refs", &refs[..1], BASE).unwrap(),
            "PR: pool/vim#3\nno refs"
        );
        // A valid reference beside an unreadable one refuses:
        // the valid one must not be silently discarded.
        let err = add_pr_references("PR: pool/vim#3\nPR: unreadable", &refs, BASE).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn remove_pr_references_drops_only_named_lines() {
        let body = "PR: pool/systemd#12\nPR: Pool/Vim#3\nPR: unreadable\ntext\n";
        let refs = vec![StagingPrRef::parse("pool/vim#3").unwrap()];
        assert_eq!(
            remove_pr_references(body, &refs, BASE),
            "PR: pool/systemd#12\nPR: unreadable\ntext\n"
        );
    }

    #[test]
    fn reviews_approved_needs_latest_verdicts_approved() {
        let head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let review = |login: &str, state: &str| GiteaReview {
            id: None,
            user: Some(GiteaOwner {
                login: login.to_string(),
            }),
            team: None,
            state: state.to_string(),
            body: None,
            commit_id: Some(head.to_string()),
            dismissed: false,
            submitted_at: None,
        };
        assert!(!reviews_approved(&[], head));
        assert!(reviews_approved(&[review("alice", "APPROVED")], head));
        assert!(!reviews_approved(
            &[
                review("alice", "APPROVED"),
                review("bob", "REQUEST_CHANGES"),
            ],
            head
        ));
        // The latest verdict per reviewer decides.
        assert!(reviews_approved(
            &[
                review("alice", "REQUEST_CHANGES"),
                review("alice", "APPROVED"),
            ],
            head
        ));
        assert!(!reviews_approved(
            &[review("alice", "REQUEST_REVIEW")],
            head
        ));
        // Comments do not block.
        assert!(reviews_approved(
            &[review("alice", "APPROVED"), review("bob", "COMMENT")],
            head
        ));
        // A stale approval, and an unpinned one, are not
        // approval of the current head.
        let mut stale = review("alice", "APPROVED");
        stale.commit_id = Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string());
        assert!(!reviews_approved(&[stale], head));
        let mut unpinned = review("alice", "APPROVED");
        unpinned.commit_id = None;
        assert!(!reviews_approved(&[unpinned], head));
        // One reviewer's stale approval beside another's
        // current one is not approval at the head either.
        let mut stale = review("bob", "APPROVED");
        stale.commit_id = Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string());
        assert!(!reviews_approved(
            &[review("alice", "APPROVED"), stale],
            head
        ));
    }

    #[test]
    fn group_title_names_at_most_five_packages() {
        let refs: Vec<StagingPrRef> = (0..7)
            .map(|n| StagingPrRef::parse(&format!("pool/pkg{n}#1")).unwrap())
            .collect();
        assert_eq!(
            group_title(&refs),
            "Update packages: pkg0, pkg1, pkg2, pkg3, pkg4 + 2 more"
        );
    }

    #[test]
    fn timestamp_utc_formats_known_epochs() {
        assert_eq!(timestamp_utc(0), "1970-01-01_00-00-00");
        assert_eq!(timestamp_utc(1_767_225_600), "2026-01-01_00-00-00");
        assert_eq!(timestamp_utc(951_782_400), "2000-02-29_00-00-00");
    }

    #[test]
    fn submodule_owner_repo_resolves_relative_and_absolute() {
        let project = StagingPrRef::parse("openSUSE/Factory#1").unwrap();
        assert_eq!(
            submodule_owner_repo("../../pool/systemd", &project, BASE),
            Some(("pool".to_string(), "systemd".to_string()))
        );
        assert_eq!(
            submodule_owner_repo("../../pool/systemd.git", &project, BASE),
            Some(("pool".to_string(), "systemd".to_string()))
        );
        assert_eq!(
            submodule_owner_repo("https://src.opensuse.org/pool/vim.git", &project, BASE),
            Some(("pool".to_string(), "vim".to_string()))
        );
        assert_eq!(
            submodule_owner_repo("git@src.opensuse.org:pool/emacs.git", &project, BASE),
            Some(("pool".to_string(), "emacs".to_string()))
        );
        assert_eq!(
            submodule_owner_repo("../vim", &project, BASE),
            Some(("openSUSE".to_string(), "vim".to_string()))
        );
        assert_eq!(submodule_owner_repo("../../pool", &project, BASE), None);
        assert_eq!(
            submodule_owner_repo("../../../pool/vim", &project, BASE),
            None
        );
        // The authority decides: the same owner/repo on
        // another host, a non-default port, or a userinfo
        // spoof naming this host before another, is not a
        // package on this instance. The default port, the
        // ssh and git transports, and host case do not name
        // another instance.
        for url in [
            "https://github.com/pool/systemd",
            "https://src.opensuse.org:8443/pool/systemd",
            "https://src.opensuse.org@github.com/pool/systemd",
            // A query/fragment or an encoded @ before the
            // slash is not userinfo: the real host is
            // github.com (or the invalid encoded host), and
            // the path after it is query/fragment text.
            "https://github.com#@src.opensuse.org/pool/systemd",
            "https://github.com?@src.opensuse.org/pool/systemd",
            "https://github.com%40src.opensuse.org/pool/systemd",
            "https://src.opensuse.org#frag/pool/systemd",
            "https://src.opensuse.org?x/pool/systemd",
            "git@github.com:pool/systemd.git",
            "ssh://git@github.com/pool/systemd",
            "pool/systemd",
            "/pool/systemd",
        ] {
            assert_eq!(submodule_owner_repo(url, &project, BASE), None, "{url}");
        }
        for url in [
            "https://src.opensuse.org:443/pool/systemd",
            "https://SRC.OPENSUSE.ORG/pool/systemd",
            "ssh://git@src.opensuse.org/pool/systemd",
            "ssh://git@src.opensuse.org:22/pool/systemd",
            "git://src.opensuse.org/pool/systemd",
        ] {
            assert_eq!(
                submodule_owner_repo(url, &project, BASE),
                Some(("pool".to_string(), "systemd".to_string())),
                "{url}"
            );
        }
        // A non-default configured port names a different
        // instance: the port-less scp-like form cannot name
        // it, like the absolute forms above. The default
        // port spelled out still matches.
        assert_eq!(
            submodule_owner_repo(
                "git@src.opensuse.org:pool/systemd.git",
                &project,
                "https://src.opensuse.org:8443",
            ),
            None
        );
        assert_eq!(
            submodule_owner_repo(
                "git@localhost:pool/systemd.git",
                &project,
                "http://localhost:3001",
            ),
            None
        );
        assert_eq!(
            submodule_owner_repo(
                "git@src.opensuse.org:pool/systemd.git",
                &project,
                "https://src.opensuse.org:443",
            ),
            Some(("pool".to_string(), "systemd".to_string()))
        );
    }

    #[test]
    fn parse_submodules_refuses_paths_that_are_not_plain_relative() {
        // A submodule path is a tree path: absolute, escaping,
        // or non-normalised spellings name no slot a removal
        // could judge, so they refuse instead of riding into
        // git as a pathspec or a cacheinfo path.
        for path in [
            "/systemd",
            "../systemd",
            "pool/../systemd",
            "./systemd",
            "pool/./systemd",
            "pool//systemd",
            "systemd/",
            ".",
            "..",
        ] {
            let list = format!(
                "submodule.systemd.path\n{path}\0submodule.systemd.url\n../../pool/systemd\0"
            );
            let err = parse_submodules(&list).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "path {path:?}");
        }
        // Glob and pathspec-magic characters are plain path
        // characters once the path itself is relative.
        for path in ["*", ":(exclude)vim", "pool/systemd"] {
            let list = format!(
                "submodule.systemd.path\n{path}\0submodule.systemd.url\n../../pool/systemd\0"
            );
            assert_eq!(parse_submodules(&list).unwrap()[0].path, path);
        }
    }

    #[test]
    fn submodule_matches_refuses_the_same_owner_repo_on_another_host() {
        // The package identity is the configured instance's
        // owner/repo: the same owner/repo on another host is
        // another package, not this pull request's submodule.
        let target = StagingPrRef::parse("openSUSE/Factory#9").unwrap();
        let reference = StagingPrRef::parse("pool/systemd#12").unwrap();
        let slot = |url: &str| Submodule {
            name: "systemd".to_string(),
            path: "systemd".to_string(),
            url: url.to_string(),
            branch: None,
        };
        assert!(!submodule_matches(
            &slot("https://github.com/pool/systemd"),
            &target,
            &reference,
            BASE
        ));
        assert!(!submodule_matches(
            &slot("git@github.com:pool/systemd.git"),
            &target,
            &reference,
            BASE
        ));
        assert!(!submodule_matches(
            &slot("pool/systemd"),
            &target,
            &reference,
            BASE
        ));
        assert!(submodule_matches(
            &slot("https://src.opensuse.org/pool/systemd"),
            &target,
            &reference,
            BASE
        ));
        assert!(submodule_matches(
            &slot("../../pool/systemd"),
            &target,
            &reference,
            BASE
        ));
    }

    #[test]
    fn base_coords_refuses_an_invalid_base_branch_or_repo() {
        // The base branch is interpolated into fetch and push
        // refspecs: a server-supplied branch carrying refspec
        // syntax refuses before any git command reads it, as
        // does a base repo that is not one owner/repo pair.
        let reference = StagingPrRef::parse("openSUSE/Factory#9").unwrap();
        let mut pr: GiteaPullRequest = serde_json::from_str(&pr_json(9, "", &[], "alice")).unwrap();
        pr.base.branch = "factory:refs/heads/evil".to_string();
        let err = base_coords(&pr, &reference).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let mut pr: GiteaPullRequest = serde_json::from_str(&pr_json(9, "", &[], "alice")).unwrap();
        pr.base.repo.as_mut().unwrap().full_name = "openSUSE/Factory/extra".to_string();
        assert!(base_coords(&pr, &reference).is_err());
    }

    /// One literal-path case for `gitlink_at`: the probed
    /// path and a sibling entry standing beside it, whose
    /// gitlink must not stand in for the probed one.
    fn gitlink_at_literal_case(path: &str, sibling: &str) {
        let dir = TestTempDir::new("staging-gitlink-literal");
        git(&dir.0, "init", &["-q", "-b", "main"]).unwrap();
        git(&dir.0, "config", &["user.name", "geectl"]).unwrap();
        git(&dir.0, "config", &["user.email", "geectl@localhost"]).unwrap();
        for (entry, sha) in [
            (path, "1111111111111111111111111111111111111111"),
            (sibling, "2222222222222222222222222222222222222222"),
        ] {
            let cacheinfo = format!("160000,{sha},{entry}");
            git(
                &dir.0,
                "update-index",
                &["--add", "--cacheinfo", &cacheinfo],
            )
            .unwrap();
        }
        git(&dir.0, "commit", &["-q", "-m", "gitlinks"]).unwrap();
        assert_eq!(
            gitlink_at(&dir.0, "HEAD", path).unwrap().as_deref(),
            Some("1111111111111111111111111111111111111111")
        );
        assert_eq!(
            gitlink_at(&dir.0, "HEAD", sibling).unwrap().as_deref(),
            Some("2222222222222222222222222222222222222222")
        );
        assert_eq!(gitlink_at(&dir.0, "HEAD", "missing").unwrap(), None);
    }

    #[test]
    fn gitlink_at_matches_the_path_literally() {
        // A submodule path holding glob characters names
        // that one tree entry: `[a]aa` reads its own
        // gitlink, not its `aaa` sibling's. Brackets are
        // the glob characters a Windows tree can carry;
        // `*` and `?` name no NTFS file, and git refuses
        // them in the index there.
        gitlink_at_literal_case("[a]aa", "aaa");
    }

    #[test]
    #[cfg(unix)]
    fn gitlink_at_matches_pathspec_magic_literally() {
        // A submodule path holding pathspec magic names that
        // one tree entry: `:(exclude)aaa` must read its own
        // gitlink; handed to `ls-tree` bare, the magic is
        // parsed as pathspec syntax and refused.
        // The colon names no NTFS file, so the case is
        // unix-only; the literal pathspec itself is
        // platform-independent.
        gitlink_at_literal_case(":(exclude)aaa", "bbb");
    }

    #[test]
    fn staging_search_approved_requires_an_approval_pinned_to_the_head() {
        // Only the package whose approval records its current
        // head selects: a stale approval and an unpinned one
        // are not approval of the head that would be staged.
        let labels = r#"[{"id": 11, "name": "staging/Backlog"}]"#;
        let list = format!(
            "[{}, {}, {}]",
            pr_json(1, "PR: pool/systemd#12", &[STAGING_BACKLOG_LABEL], "alice"),
            pr_json(2, "PR: pool/vim#3", &[STAGING_BACKLOG_LABEL], "alice"),
            pr_json(3, "PR: pool/emacs#7", &[STAGING_BACKLOG_LABEL], "alice"),
        );
        let head = |number: u64, sha: &str| {
            pr_json(number, "", &[], "alice")
                .replace("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", sha)
        };
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/labels?page=1&limit=50",
                labels,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls?state=open&labels=11&page=1&limit=50",
                &list,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/pulls/12",
                &head(12, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/pulls/12/reviews?page=1&limit=50",
                r#"[{"id": 1, "user": {"login": "bob"}, "state": "APPROVED", "body": "", "commit_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "dismissed": false}]"#,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/vim/pulls/3",
                &head(3, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/vim/pulls/3/reviews?page=1&limit=50",
                r#"[{"id": 2, "user": {"login": "bob"}, "state": "APPROVED", "body": "", "commit_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "dismissed": false}]"#,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/emacs/pulls/7",
                &head(7, "cccccccccccccccccccccccccccccccccccccccc"),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/emacs/pulls/7/reviews?page=1&limit=50",
                r#"[{"id": 3, "user": {"login": "bob"}, "state": "APPROVED", "body": "", "dismissed": false}]"#,
            );
        let result = client(&http)
            .staging_search(
                "openSUSE",
                "Factory",
                &StagingSearchOptions {
                    staging_type: StagingType::Backlog,
                    package_review_state: PackageReviewState::Approved,
                    target_branches: Vec::new(),
                },
            )
            .unwrap();
        assert_eq!(
            result
                .entries
                .iter()
                .map(|entry| entry.pr.number)
                .collect::<Vec<_>>(),
            vec![1],
            "only the head-pinned approval selects"
        );
    }

    #[test]
    fn staging_search_approved_skips_closed_merged_and_draft_packages() {
        // An approval pinning the head of a package pull
        // request that can no longer land — closed
        // unmerged, merged, or draft — is stale like an
        // approval on a moved head: only the open,
        // non-draft package selects its staging PR.
        let labels = r#"[{"id": 11, "name": "staging/Backlog"}]"#;
        let list = format!(
            "[{}, {}, {}, {}]",
            pr_json(1, "PR: pool/systemd#12", &[STAGING_BACKLOG_LABEL], "alice"),
            pr_json(2, "PR: pool/vim#3", &[STAGING_BACKLOG_LABEL], "alice"),
            pr_json(3, "PR: pool/emacs#7", &[STAGING_BACKLOG_LABEL], "alice"),
            pr_json(4, "PR: pool/zsh#9", &[STAGING_BACKLOG_LABEL], "alice"),
        );
        let approved = |id: u64| {
            format!(
                r#"[{{"id": {id}, "user": {{"login": "bob"}}, "state": "APPROVED", "body": "", "commit_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "dismissed": false}}]"#
            )
        };
        let closed =
            pr_json(3, "", &[], "alice").replace(r#""state": "open""#, r#""state": "closed""#);
        let merged = pr_json(7, "", &[], "alice")
            .replace(r#""state": "open""#, r#""state": "closed""#)
            .replace(r#""merged": false"#, r#""merged": true"#);
        let draft = pr_json(9, "", &[], "alice").replace(r#""draft": false"#, r#""draft": true"#);
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/labels?page=1&limit=50",
                labels,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls?state=open&labels=11&page=1&limit=50",
                &list,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/pulls/12",
                &pr_json(12, "", &[], "alice"),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/pulls/12/reviews?page=1&limit=50",
                &approved(1),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/vim/pulls/3",
                &closed,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/vim/pulls/3/reviews?page=1&limit=50",
                &approved(2),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/emacs/pulls/7",
                &merged,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/emacs/pulls/7/reviews?page=1&limit=50",
                &approved(3),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/zsh/pulls/9",
                &draft,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/zsh/pulls/9/reviews?page=1&limit=50",
                &approved(4),
            );
        let result = client(&http)
            .staging_search(
                "openSUSE",
                "Factory",
                &StagingSearchOptions {
                    staging_type: StagingType::Backlog,
                    package_review_state: PackageReviewState::Approved,
                    target_branches: Vec::new(),
                },
            )
            .unwrap();
        assert_eq!(
            result
                .entries
                .iter()
                .map(|entry| entry.pr.number)
                .collect::<Vec<_>>(),
            vec![1],
            "only the open non-draft approved package selects"
        );
    }

    #[test]
    fn staging_remove_refuses_a_submodule_on_another_host() {
        // A slot whose URL names the same owner/repo on
        // another host is not the package's submodule on this
        // instance: the removal refuses and pushes nothing.
        let fixture = staging_remove_fixture_named_slots(
            &[("systemd", "systemd", "https://github.com/pool/systemd")],
            &[],
        );
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package)
            .with_patch_error(&fixture.target_url(), ErrorKind::ServerError);
        let options = remove_options(&["pool/systemd#12"], false);
        let err = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        assert!(
            err.to_string().contains("unable to find a submodule"),
            "error: {err}"
        );
        assert_eq!(fixture.head_branch_sha(), fixture.initial_head);
    }

    /// One literal-path removal case: the removed slot
    /// stands at `path`, a second package's slot at
    /// `sibling`, the entry a non-literal pathspec for
    /// `path` would select. Removing the first must leave
    /// the sibling standing.
    fn staging_remove_literal_path_case(path: &str, sibling: &str) {
        let fixture = staging_remove_fixture_named_slots(
            &[("systemd", path, "systemd"), ("vim", sibling, "vim")],
            &[],
        );
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package)
            .with_patch_error(&fixture.target_url(), ErrorKind::ServerError);
        let options = remove_options(&["pool/systemd#12"], false);
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let tree = git(
            &fixture.head_repo,
            "ls-tree",
            &["-r", "refs/heads/for/factory/group-1"],
        )
        .unwrap();
        assert!(
            tree.lines()
                .any(|line| line.ends_with(&format!("\t{sibling}"))),
            "the sibling gitlink stands; tree: {tree}"
        );
        assert!(
            !tree
                .lines()
                .any(|line| line.ends_with(&format!("\t{path}"))),
            "the literal-path gitlink is gone; tree: {tree}"
        );
    }

    #[test]
    fn staging_remove_literal_glob_path_removes_only_that_slot() {
        // The removed slot stands at `systemd[1]`: removing
        // it must not take the `systemd1` entry the glob
        // would match with it. Brackets are the glob
        // characters a Windows tree can carry; `*` and `?`
        // name no NTFS file, and git refuses them in the
        // index there.
        staging_remove_literal_path_case("systemd[1]", "systemd1");
    }

    #[test]
    #[cfg(unix)]
    fn staging_remove_star_path_removes_only_that_slot() {
        // The removed slot stands at the path `*`: removing
        // it must not take every other entry the glob would
        // match with it. The star names no NTFS file, so
        // the case is unix-only; the literal pathspec itself
        // is platform-independent.
        staging_remove_literal_path_case("*", "vim");
    }

    #[test]
    fn staging_search_filters_by_label_branch_and_reviews() {
        let labels =
            r#"[{"id": 11, "name": "staging/Backlog"}, {"id": 12, "name": "staging/In Progress"}]"#;
        let list = format!(
            "[{}, {}, {}]",
            pr_json(1, "PR: pool/systemd#12", &["staging/Backlog"], "alice"),
            pr_json(2, "", &["staging/Backlog"], "alice"),
            pr_json(3, "PR: pool/vim#3", &["staging/Backlog"], "alice"),
        );
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/labels?page=1&limit=50",
                labels,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls?state=open&labels=11&page=1&limit=50",
                &list,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/pulls/12",
                &pr_json(12, "", &[], "alice"),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/systemd/pulls/12/reviews?page=1&limit=50",
                r#"[{"id": 1, "user": {"login": "bob"}, "state": "APPROVED", "body": "", "commit_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "dismissed": false}]"#,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/vim/pulls/3",
                &pr_json(3, "", &[], "alice"),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/pool/vim/pulls/3/reviews?page=1&limit=50",
                r#"[{"id": 2, "user": {"login": "bob"}, "state": "REQUEST_CHANGES", "body": "", "dismissed": false}]"#,
            );
        let result = client(&http)
            .staging_search(
                "openSUSE",
                "Factory",
                &StagingSearchOptions {
                    staging_type: StagingType::Backlog,
                    package_review_state: PackageReviewState::Approved,
                    target_branches: vec!["factory".to_string()],
                },
            )
            .unwrap();
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].pr.number, 1);
        assert_eq!(
            result.entries[0].references[0].to_string(),
            "pool/systemd#12"
        );
        assert_eq!(result.skipped.len(), 1);
        assert_eq!(result.skipped[0].number, 2);
    }

    #[test]
    fn staging_search_unknown_label_is_refused() {
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/labels?page=1&limit=50",
            r#"[{"id": 1, "name": "bug"}]"#,
        );
        let err = client(&http)
            .staging_search(
                "openSUSE",
                "Factory",
                &StagingSearchOptions {
                    staging_type: StagingType::Backlog,
                    package_review_state: PackageReviewState::All,
                    target_branches: Vec::new(),
                },
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("staging/Backlog"));
    }

    #[test]
    fn staging_group_dry_run_reads_nothing() {
        let http = FakeHttp::new();
        let options = StagingGroupOptions {
            sources: vec![StagingPrRef::parse("openSUSE/Factory#1").unwrap()],
            ..Default::default()
        };
        let result = client(&http)
            .staging_group(&options, &DryRun::new(true))
            .unwrap();
        assert!(result.is_none());
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn staging_group_conflicts_are_refused_before_reads() {
        let http = FakeHttp::new();
        let options = StagingGroupOptions {
            sources: vec![StagingPrRef::parse("openSUSE/Factory#1").unwrap()],
            target: Some(StagingPrRef::parse("openSUSE/Factory#9").unwrap()),
            title: Some("x".to_string()),
            ..Default::default()
        };
        let err = client(&http)
            .staging_group(&options, &DryRun::new(true))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn staging_group_into_existing_moves_references_and_closes() {
        let source = pr_json(1, "PR: pool/systemd#12", &["staging/Backlog"], "alice");
        let target = pr_json(9, "PR: pool/vim#3", &["staging/Backlog"], "alice");
        let edited = pr_json(
            9,
            "PR: pool/vim#3\nPR: pool/systemd#12",
            &["staging/Backlog", "staging/In Progress"],
            "alice",
        );
        // After the Backlog label removal the target carries
        // only In Progress: the removal verification, the
        // final re-read, and the discoverability re-read all
        // answer that state. The edit and the label add use
        // their mutation responses, so no GET answers the
        // pre-removal state.
        let grouped = pr_json(
            9,
            "PR: pool/vim#3
PR: pool/systemd#12",
            &["staging/In Progress"],
            "alice",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/1",
                &source,
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/9",
                &[&target, &target, &grouped, &grouped, &grouped],
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/9",
                &edited,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/labels?page=1&limit=50",
                r#"[{"id": 11, "name": "staging/Backlog"}, {"id": 12, "name": "staging/In Progress"}]"#,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/issues/9/labels",
                r#"[{"id": 11, "name": "staging/Backlog"}, {"id": 12, "name": "staging/In Progress"}]"#,
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/issues/9/labels/11",
                "",
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/issues/1",
                r#"{"number": 1, "title": "staging 1", "body": "", "state": "closed", "user": {"login": "alice"}, "labels": [], "repository": {"full_name": "openSUSE/Factory"}}"#,
            );
        let options = StagingGroupOptions {
            sources: vec![StagingPrRef::parse("openSUSE/Factory#1").unwrap()],
            target: Some(StagingPrRef::parse("openSUSE/Factory#9").unwrap()),
            ..Default::default()
        };
        let result = client(&http)
            .staging_group(&options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert!(!result.created);
        assert_eq!(result.target.number, 9);
        assert_eq!(result.references[0].to_string(), "pool/systemd#12");
        assert_eq!(result.closed.len(), 1);
        assert!(
            result.warnings.is_empty(),
            "warnings: {:?}",
            result.warnings
        );
        let patches = http.patch_calls();
        assert!(
            patches[0].1.contains("pool/systemd#12"),
            "the target body gains the reference; body: {}",
            patches[0].1
        );
        assert!(
            patches[0].1.contains("allow_maintainer_edit"),
            "maintainer edits are allowed; body: {}",
            patches[0].1
        );
    }

    #[test]
    fn staging_group_into_existing_refuses_malformed_target_reference() {
        let source = pr_json(1, "PR: pool/systemd#12", &["staging/Backlog"], "alice");
        let target = pr_json(
            9,
            "PR: pool/vim#3\nPR: not a reference",
            &["staging/Backlog"],
            "alice",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/1",
                &source,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/9",
                &target,
            );
        let options = StagingGroupOptions {
            sources: vec![StagingPrRef::parse("openSUSE/Factory#1").unwrap()],
            target: Some(StagingPrRef::parse("openSUSE/Factory#9").unwrap()),
            ..Default::default()
        };
        let err = client(&http)
            .staging_group(&options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not a reference"), "error: {err}");
        assert!(
            http.patch_calls().is_empty(),
            "target and sources untouched"
        );
        assert!(http.post_calls().is_empty());
        assert!(http.delete_calls().is_empty());
    }

    #[test]
    fn staging_group_keeps_backlog_when_in_progress_label_fails() {
        let source = pr_json(1, "PR: pool/systemd#12", &["staging/Backlog"], "alice");
        let target = pr_json(9, "PR: pool/vim#3", &["staging/Backlog"], "alice");
        let edited = pr_json(
            9,
            "PR: pool/vim#3\nPR: pool/systemd#12",
            &["staging/Backlog"],
            "alice",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/1",
                &source,
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/9",
                &[&target, &target, &edited, &edited],
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/9",
                &edited,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/labels?page=1&limit=50",
                r#"[{"id": 11, "name": "staging/Backlog"}, {"id": 12, "name": "staging/In Progress"}]"#,
            )
            .with_post_error(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/issues/9/labels",
                ErrorKind::ServerError,
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/issues/9/labels/11",
                "",
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/issues/1",
                r#"{"number": 1, "title": "staging 1", "body": "", "state": "closed", "user": {"login": "alice"}, "labels": [], "repository": {"full_name": "openSUSE/Factory"}}"#,
            );
        let options = StagingGroupOptions {
            sources: vec![StagingPrRef::parse("openSUSE/Factory#1").unwrap()],
            target: Some(StagingPrRef::parse("openSUSE/Factory#9").unwrap()),
            ..Default::default()
        };
        let result = client(&http)
            .staging_group(&options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("In Progress")),
            "warnings: {:?}",
            result.warnings
        );
        assert_eq!(
            result.warnings.len(),
            1,
            "only the failed In Progress add warns: {:?}",
            result.warnings
        );
        assert!(
            http.delete_calls().is_empty(),
            "Backlog stays when In Progress could not be added"
        );
    }

    #[test]
    fn staging_group_leaves_sources_open_when_target_undiscoverable() {
        // Target carries neither staging label and adding
        // In Progress fails: closing the source would drop
        // its package from staging discovery.
        let source = pr_json(1, "PR: pool/systemd#12", &["staging/Backlog"], "alice");
        let target = pr_json(9, "PR: pool/vim#3", &[], "alice");
        let edited = pr_json(9, "PR: pool/vim#3\nPR: pool/systemd#12", &[], "alice");
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/1",
                &source,
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/9",
                &[&target, &target, &edited, &edited],
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/9",
                &edited,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/labels?page=1&limit=50",
                r#"[{"id": 11, "name": "staging/Backlog"}, {"id": 12, "name": "staging/In Progress"}]"#,
            )
            .with_post_error(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/issues/9/labels",
                ErrorKind::ServerError,
            );
        let options = StagingGroupOptions {
            sources: vec![StagingPrRef::parse("openSUSE/Factory#1").unwrap()],
            target: Some(StagingPrRef::parse("openSUSE/Factory#9").unwrap()),
            ..Default::default()
        };
        let result = client(&http)
            .staging_group(&options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert!(result.closed.is_empty(), "source stays open");
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("leaving the grouped sources open")),
            "warnings: {:?}",
            result.warnings
        );
        assert_eq!(
            result.warnings.len(),
            2,
            "the failed In Progress add and the undiscoverable target warn, nothing else: {:?}",
            result.warnings
        );
    }

    #[test]
    fn staging_group_leaves_source_open_with_concurrent_reference() {
        // A reference added to the source after it was read
        // was not grouped into the target: closing the source
        // would drop it from staging discovery.
        let source = pr_json(1, "PR: pool/systemd#12", &["staging/Backlog"], "alice");
        let source_fresh = pr_json(
            1,
            "PR: pool/systemd#12\nPR: pool/emacs#7",
            &["staging/Backlog"],
            "alice",
        );
        let target = pr_json(9, "PR: pool/vim#3", &["staging/Backlog"], "alice");
        let edited = pr_json(
            9,
            "PR: pool/vim#3\nPR: pool/systemd#12",
            &["staging/Backlog", "staging/In Progress"],
            "alice",
        );
        // After the Backlog label removal the target carries
        // only In Progress: the removal verification, the
        // final re-read, and the discoverability re-read all
        // answer that state. The edit and the label add use
        // their mutation responses, so no GET answers the
        // pre-removal state.
        let grouped = pr_json(
            9,
            "PR: pool/vim#3
PR: pool/systemd#12",
            &["staging/In Progress"],
            "alice",
        );
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/1",
                &[&source, &source_fresh],
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/9",
                &[&target, &target, &grouped, &grouped, &grouped],
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/9",
                &edited,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/labels?page=1&limit=50",
                r#"[{"id": 11, "name": "staging/Backlog"}, {"id": 12, "name": "staging/In Progress"}]"#,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/issues/9/labels",
                r#"[{"id": 11, "name": "staging/Backlog"}, {"id": 12, "name": "staging/In Progress"}]"#,
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/issues/9/labels/11",
                "",
            );
        let options = StagingGroupOptions {
            sources: vec![StagingPrRef::parse("openSUSE/Factory#1").unwrap()],
            target: Some(StagingPrRef::parse("openSUSE/Factory#9").unwrap()),
            remove_pr_references: true,
            ..Default::default()
        };
        let result = client(&http)
            .staging_group(&options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert!(result.closed.is_empty(), "source stays open");
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("pool/emacs#7")),
            "warnings: {:?}",
            result.warnings
        );
        assert_eq!(
            result.warnings.len(),
            1,
            "only the concurrent-reference warning; the Backlog removal verification must not add its own: {:?}",
            result.warnings
        );
        assert!(
            http.patch_calls()
                .iter()
                .all(|(url, _, _)| !url.ends_with("/pulls/1") && !url.ends_with("/issues/1")),
            "source neither stripped nor closed: {:?}",
            http.patch_calls()
        );
    }

    #[test]
    fn staging_group_refuses_a_source_without_backlog_label() {
        let source = pr_json(1, "PR: pool/systemd#12", &[], "alice");
        let http = FakeHttp::new().with_get(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/1",
            &source,
        );
        let options = StagingGroupOptions {
            sources: vec![StagingPrRef::parse("openSUSE/Factory#1").unwrap()],
            target: Some(StagingPrRef::parse("openSUSE/Factory#9").unwrap()),
            ..Default::default()
        };
        let err = client(&http)
            .staging_group(&options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("staging/Backlog"));
    }

    #[test]
    fn staging_remove_dry_run_reads_nothing() {
        let http = FakeHttp::new();
        let options = StagingRemoveOptions {
            target: StagingPrRef::parse("openSUSE/Factory#9").unwrap(),
            remove: vec![StagingPrRef::parse("pool/systemd#12").unwrap()],
            close_removed: false,
        };
        let result = client(&http)
            .staging_remove(&options, &DryRun::new(true))
            .unwrap();
        assert!(result.is_none());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn staging_remove_refuses_unreferenced_package() {
        // The body does not name systemd and no removal of it
        // ever landed — its submodule still stands at the
        // staged gitlink — so this is not a retry and refuses
        // with nothing pushed.
        let fixture = staging_remove_fixture(&["systemd"], &[]);
        let target = target_pr_json("PR: pool/vim#3", &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], false);
        let err = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not referenced"), "error: {err}");
        assert!(err.to_string().contains("pool/systemd#12"));
        assert_eq!(fixture.head_branch_sha(), fixture.initial_head);
        assert!(http.patch_calls().is_empty());
    }

    fn client_at<'a>(http: &'a dyn crate::http::HttpClient, base: &str) -> GiteaClient<'a> {
        GiteaClient::with_base(
            http,
            base,
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap()
    }

    /// The target project pull request (`openSUSE/Factory#9`,
    /// head `alice:for/factory/group-1`, base `factory`) with
    /// the real head and base SHAs of a git fixture.
    fn target_pr_json(body: &str, head_sha: &str, base_sha: &str) -> String {
        let body = body
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        format!(
            r#"{{"number": 9, "user": {{"login": "alice"}}, "title": "staging 9", "body": "{body}", "labels": [{{"id": 12, "name": "staging/In Progress"}}], "state": "open", "draft": false, "merged": false, "mergeable": true, "allow_maintainer_edit": true, "html_url": "{BASE}/openSUSE/Factory/pulls/9", "updated_at": "2026-12-19T00:00:00Z", "head": {{"label": "alice:for/factory/group-1", "ref": "for/factory/group-1", "sha": "{head_sha}", "repo": {{"full_name": "alice/Factory"}}}}, "base": {{"label": "factory", "ref": "factory", "sha": "{base_sha}", "repo": {{"full_name": "openSUSE/Factory"}}}}}}"#
        )
    }

    /// A staging-removal git fixture served over smart HTTP:
    /// the base repo `openSUSE/Factory` on `factory` carrying
    /// `base_packages` as submodules, and the head repo
    /// `alice/Factory` on `for/factory/group-1` one commit
    /// ahead carrying `head_packages`. A package in both
    /// stands at a different gitlink in the head, so removing
    /// it reverts; a package only in the head drops. The
    /// submodule URLs are the relative `../../pool/<package>`
    /// the project repo records.
    struct StagingRemoveFixture {
        _dir: TestTempDir,
        _server: HttpBackendServer,
        base_url: String,
        head_repo: std::path::PathBuf,
        initial_head: String,
        base_sha: String,
    }

    impl StagingRemoveFixture {
        fn target_url(&self) -> String {
            format!("{}/api/v1/repos/openSUSE/Factory/pulls/9", self.base_url)
        }

        fn package_url(&self, repo: &str, number: u64) -> String {
            format!("{}/api/v1/repos/pool/{repo}/pulls/{number}", self.base_url)
        }

        fn head_branch_sha(&self) -> String {
            git(
                &self.head_repo,
                "rev-parse",
                &["refs/heads/for/factory/group-1"],
            )
            .unwrap()
            .trim()
            .to_string()
        }

        /// Refuse every further push to the head repo: a retry
        /// that still pushes fails, so a passing retry proves
        /// it pushed nothing.
        fn reject_pushes(&self) {
            let hook = self.head_repo.join("hooks").join("pre-receive");
            std::fs::write(&hook, "#!/bin/sh\nexit 1\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
    }

    fn staging_remove_fixture(
        head_packages: &[&str],
        base_packages: &[&str],
    ) -> StagingRemoveFixture {
        let head_slots: Vec<(&str, &str)> = head_packages
            .iter()
            .map(|package| (*package, *package))
            .collect();
        let base_slots: Vec<(&str, &str)> = base_packages
            .iter()
            .map(|package| (*package, *package))
            .collect();
        staging_remove_fixture_slots(&head_slots, &base_slots)
    }

    /// The same fixture with explicit submodule slots:
    /// `(path, package)` pairs, so one package can stand in
    /// several slots at different paths.
    fn staging_remove_fixture_slots<'a>(
        head_slots: &[(&'a str, &'a str)],
        base_slots: &[(&'a str, &'a str)],
    ) -> StagingRemoveFixture {
        let named = |slots: &[(&'a str, &'a str)]| -> Vec<(&'a str, &'a str, &'a str)> {
            slots
                .iter()
                .map(|(path, package)| (*path, *path, *package))
                .collect()
        };
        staging_remove_fixture_named_slots(&named(head_slots), &named(base_slots))
    }

    /// The same fixture with explicit submodule names:
    /// `(name, path, package)` triples, so two slots can
    /// share one name at different paths.
    fn staging_remove_fixture_named_slots(
        head_slots: &[(&str, &str, &str)],
        base_slots: &[(&str, &str, &str)],
    ) -> StagingRemoveFixture {
        staging_remove_fixture_orphan_sections(head_slots, base_slots, &[])
    }

    /// The same fixture with extra head `.gitmodules`
    /// sections carrying no gitlink: orphan slots, and
    /// slots sharing a path with a gitlink slot.
    fn staging_remove_fixture_orphan_sections(
        head_slots: &[(&str, &str, &str)],
        base_slots: &[(&str, &str, &str)],
        head_orphans: &[(&str, &str, &str)],
    ) -> StagingRemoveFixture {
        staging_remove_fixture_base_gitlinks(head_slots, base_slots, head_orphans, &[])
    }

    /// The same fixture with base gitlinks carrying no
    /// `.gitmodules` section: `(name, path, package)`
    /// triples whose path stands in the base tree only.
    fn staging_remove_fixture_base_gitlinks(
        head_slots: &[(&str, &str, &str)],
        base_slots: &[(&str, &str, &str)],
        head_orphans: &[(&str, &str, &str)],
        base_gitlink_only: &[(&str, &str, &str)],
    ) -> StagingRemoveFixture {
        fn gitmodules(slots: &[(&str, &str, &str)]) -> String {
            slots
                .iter()
                .map(|(name, path, package)| {
                    // A package value carrying a URL stands
                    // verbatim; a bare package name is the
                    // relative pool URL the project records.
                    let url = if package.contains("://") {
                        (*package).to_string()
                    } else {
                        format!("../../pool/{package}")
                    };
                    format!("[submodule \"{name}\"]\n\tpath = {path}\n\turl = {url}\n")
                })
                .collect()
        }
        fn stage_packages(
            dir: &std::path::Path,
            slots: &[(&str, &str, &str)],
            orphans: &[(&str, &str, &str)],
            gitlink_only: &[(&str, &str, &str)],
            seed: u64,
        ) {
            if slots.is_empty() && orphans.is_empty() {
                let _ = std::fs::remove_file(dir.join(".gitmodules"));
            } else {
                let sections: Vec<(&str, &str, &str)> =
                    slots.iter().chain(orphans.iter()).copied().collect();
                std::fs::write(dir.join(".gitmodules"), gitmodules(&sections)).unwrap();
                git(dir, "add", &["--", ".gitmodules"]).unwrap();
            }
            for (index, (_name, path, _package)) in
                slots.iter().chain(gitlink_only.iter()).enumerate()
            {
                let cacheinfo = format!("160000,{:040x},{}", seed + index as u64, path);
                git(dir, "update-index", &["--add", "--cacheinfo", &cacheinfo]).unwrap();
            }
        }

        let dir = TestTempDir::new("staging-remove");
        let root = dir.0.clone();
        for owner in ["alice", "openSUSE"] {
            std::fs::create_dir_all(root.join(owner)).unwrap();
        }
        git(
            &root,
            "init",
            &["--bare", "-b", "factory", "openSUSE/Factory.git"],
        )
        .unwrap();
        git(
            &root,
            "init",
            &["--bare", "-b", "for/factory/group-1", "alice/Factory.git"],
        )
        .unwrap();
        for bare in ["openSUSE/Factory.git", "alice/Factory.git"] {
            git(&root.join(bare), "config", &["http.receivepack", "true"]).unwrap();
        }
        git(&root, "init", &["-b", "factory", "work"]).unwrap();
        let work = root.join("work");
        git(&work, "config", &["--local", "user.name", "geectl"]).unwrap();
        git(
            &work,
            "config",
            &["--local", "user.email", "geectl@localhost"],
        )
        .unwrap();
        std::fs::write(work.join("README"), "factory\n").unwrap();
        git(&work, "add", &["--", "README"]).unwrap();
        stage_packages(&work, base_slots, &[], base_gitlink_only, 0x1000);
        git(&work, "commit", &["--quiet", "-m", "base"]).unwrap();
        let base_sha = head_sha(&work).unwrap();
        git(
            &work,
            "push",
            &[
                "--quiet",
                "../openSUSE/Factory.git",
                "HEAD:refs/heads/factory",
            ],
        )
        .unwrap();
        std::fs::write(
            work.join("staged"),
            head_slots
                .iter()
                .map(|(_name, path, _package)| *path)
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .unwrap();
        git(&work, "add", &["--", "staged"]).unwrap();
        stage_packages(&work, head_slots, head_orphans, &[], 0x2000);
        git(&work, "commit", &["--quiet", "-m", "stage packages"]).unwrap();
        let initial_head = head_sha(&work).unwrap();
        git(
            &work,
            "push",
            &[
                "--quiet",
                "../alice/Factory.git",
                "HEAD:refs/heads/for/factory/group-1",
            ],
        )
        .unwrap();
        let server = HttpBackendServer::new(root.clone());
        let base_url = format!("http://127.0.0.1:{}", server.port);
        StagingRemoveFixture {
            _dir: dir,
            _server: server,
            base_url,
            head_repo: root.join("alice").join("Factory.git"),
            initial_head,
            base_sha,
        }
    }

    fn remove_options(remove: &[&str], close_removed: bool) -> StagingRemoveOptions {
        StagingRemoveOptions {
            target: StagingPrRef::parse("openSUSE/Factory#9").unwrap(),
            remove: remove
                .iter()
                .map(|reference| StagingPrRef::parse(reference).unwrap())
                .collect(),
            close_removed,
        }
    }

    #[test]
    fn staging_remove_retry_after_body_edit_failure() {
        // The base carries no gitlink, so the removal drops
        // the submodule: the push lands, the body edit fails,
        // and the retry finds no submodule left to remove.
        let fixture = staging_remove_fixture(&["systemd"], &[]);
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package)
            .with_patch_error(&fixture.target_url(), ErrorKind::ServerError);
        let options = remove_options(&["pool/systemd#12"], false);
        let err = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        assert_ne!(pushed, fixture.initial_head, "the removal was pushed");
        assert!(
            err.to_string().contains(&pushed),
            "the error names the pushed commit; error: {err}"
        );
        // The retry must not push again: the head repo now
        // refuses pushes, and the body still names the package.
        // Its body edit fails once more before the last retry
        // finishes the removal.
        fixture.reject_pushes();
        let target = target_pr_json(body, &pushed, &fixture.base_sha);
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package)
            .with_patch_error(&fixture.target_url(), ErrorKind::ServerError);
        let err = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        assert!(
            err.to_string().contains(&pushed),
            "the error names the pushed commit; error: {err}"
        );
        assert_eq!(fixture.head_branch_sha(), pushed);
        let edited = target_pr_json("PR: pool/vim#3", &pushed, &fixture.base_sha);
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package)
            .with_patch(&fixture.target_url(), &edited);
        let result = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(result.commit, pushed);
        assert_eq!(fixture.head_branch_sha(), pushed);
        let patches = http.patch_calls();
        assert_eq!(patches.len(), 1);
        assert!(
            patches[0].1.contains("pool/vim#3") && !patches[0].1.contains("pool/systemd#12"),
            "the retry drops only the removed reference; body: {}",
            patches[0].1
        );
    }

    #[test]
    fn staging_remove_preserves_concurrent_reference_addition() {
        // First attempt pushes the removal, body edit fails.
        // On retry a reference is added after the initial read
        // (modelled by the second target GET): the PATCH must
        // be built from the re-read body, not the stale one.
        let fixture = staging_remove_fixture(&["systemd"], &[]);
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package)
            .with_patch_error(&fixture.target_url(), ErrorKind::ServerError);
        let options = remove_options(&["pool/systemd#12"], false);
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        fixture.reject_pushes();
        let stale = target_pr_json(body, &pushed, &fixture.base_sha);
        let concurrent = target_pr_json(
            "PR: pool/systemd#12\nPR: pool/vim#3\nPR: pool/emacs#7\nnote",
            &pushed,
            &fixture.base_sha,
        );
        let edited = target_pr_json(
            "PR: pool/vim#3\nPR: pool/emacs#7\nnote",
            &pushed,
            &fixture.base_sha,
        );
        let http = FakeHttp::new()
            .with_get_sequence(&fixture.target_url(), &[&stale, &concurrent])
            .with_get(&fixture.package_url("systemd", 12), &package)
            .with_patch(&fixture.target_url(), &edited);
        let result = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(result.commit, pushed);
        let patches = http.patch_calls();
        assert_eq!(patches.len(), 1);
        assert!(
            patches[0].1.contains("pool/emacs#7") && patches[0].1.contains("note"),
            "concurrent edit preserved; body: {}",
            patches[0].1
        );
        assert!(!patches[0].1.contains("pool/systemd#12"));
    }

    #[test]
    fn staging_remove_refuses_genuinely_missing_submodule() {
        // First attempt, no removal commit anywhere: the body
        // names systemd but the head carries no submodule for
        // it, so the removal refuses and pushes nothing.
        let fixture = staging_remove_fixture(&["vim"], &[]);
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], false);
        let err = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("unable to find a submodule"),
            "error: {err}"
        );
        assert_eq!(fixture.head_branch_sha(), fixture.initial_head);
        assert!(http.patch_calls().is_empty());
    }

    #[test]
    fn staging_remove_retry_mixed_already_removed_and_present() {
        // systemd was removed and pushed before the body edit
        // failed; the retry removes systemd and vim together:
        // systemd recovers from its pushed commit, vim is
        // removed and pushed now.
        let fixture = staging_remove_fixture(&["systemd", "vim"], &[]);
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let systemd = pr_json(12, "", &[], "alice");
        let vim = pr_json(3, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &systemd)
            .with_patch_error(&fixture.target_url(), ErrorKind::ServerError);
        let options = remove_options(&["pool/systemd#12"], false);
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        assert_ne!(pushed, fixture.initial_head);
        let target = target_pr_json(body, &pushed, &fixture.base_sha);
        let edited = target_pr_json("", &pushed, &fixture.base_sha);
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &systemd)
            .with_get(&fixture.package_url("vim", 3), &vim)
            .with_patch(&fixture.target_url(), &edited);
        let options = remove_options(&["pool/systemd#12", "pool/vim#3"], false);
        // Vim's removal pushes, but the fresh read still
        // names the pre-push head: a recoverable conflict,
        // and the retry finishes on the pushed commit.
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        fixture.reject_pushes();
        let target = target_pr_json(body, &pushed, &fixture.base_sha);
        let edited = target_pr_json("", &pushed, &fixture.base_sha);
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &systemd)
            .with_get(&fixture.package_url("vim", 3), &vim)
            .with_patch(&fixture.target_url(), &edited);
        let result = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(result.commit, pushed);
        assert_eq!(fixture.head_branch_sha(), result.commit);
        let subjects = git(
            &fixture.head_repo,
            "log",
            &["--format=%s", "refs/heads/for/factory/group-1"],
        )
        .unwrap();
        assert!(
            subjects.contains("Remove package pull request pool/systemd#12"),
            "subjects: {subjects}"
        );
        assert!(
            subjects.contains("Remove package pull request pool/vim#3"),
            "subjects: {subjects}"
        );
        let tree = git(
            &fixture.head_repo,
            "ls-tree",
            &["-r", "refs/heads/for/factory/group-1"],
        )
        .unwrap();
        assert!(
            !tree
                .lines()
                .any(|line| line.ends_with("\tsystemd") || line.ends_with("\tvim")),
            "both gitlinks are gone; tree: {tree}"
        );
    }

    #[test]
    fn staging_remove_retry_after_body_already_dropped() {
        // The body edit landed but its answer was lost, so
        // the retry's body no longer names the package; the
        // verified removal commit still lets the retry finish
        // (here: close the removed pull request) with no push.
        let fixture = staging_remove_fixture(&["systemd"], &[]);
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package)
            .with_patch_error(&fixture.target_url(), ErrorKind::ServerError);
        let options = remove_options(&["pool/systemd#12"], false);
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        fixture.reject_pushes();
        let target = target_pr_json("PR: pool/vim#3", &pushed, &fixture.base_sha);
        let close_url = format!("{}/api/v1/repos/pool/systemd/issues/12", fixture.base_url);
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package)
            .with_patch(&fixture.target_url(), &target)
            .with_patch(
                &close_url,
                r#"{"number": 12, "title": "systemd", "body": "", "state": "closed", "user": {"login": "alice"}, "labels": [], "repository": {"full_name": "pool/systemd"}}"#,
            );
        let options = remove_options(&["pool/systemd#12"], true);
        let result = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(result.commit, pushed);
        assert_eq!(fixture.head_branch_sha(), pushed);
        assert_eq!(
            result
                .closed
                .iter()
                .map(|reference| reference.to_string())
                .collect::<Vec<_>>(),
            vec!["pool/systemd#12"]
        );
    }

    #[test]
    fn staging_remove_close_removed_skips_merged_and_closed() {
        // A removed pull request that already merged (or was
        // closed) must not be reported as closed by the
        // removal: closing it again PATCHes `state: closed`
        // as a no-op. Each removed pull request is re-read
        // before closing, like the grouping close re-reads
        // its sources, and a merged or already-closed one
        // stays out of `closed` with a warning naming it.
        for (merged, warning) in [(true, "already merged"), (false, "already closed")] {
            let fixture = staging_remove_fixture(&["systemd"], &[]);
            let body = "PR: pool/systemd#12\nPR: pool/vim#3";
            let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
            let package = pr_json(12, "", &[], "alice")
                .replace(r#""state": "open""#, r#""state": "closed""#)
                .replace(r#""merged": false"#, &format!(r#""merged": {merged}"#));
            let http = FakeHttp::new()
                .with_get(&fixture.target_url(), &target)
                .with_get(&fixture.package_url("systemd", 12), &package)
                .with_patch_error(&fixture.target_url(), ErrorKind::ServerError);
            let options = remove_options(&["pool/systemd#12"], false);
            client_at(&http, &fixture.base_url)
                .staging_remove(&options, &DryRun::new(false))
                .unwrap_err();
            let pushed = fixture.head_branch_sha();
            fixture.reject_pushes();
            let target = target_pr_json("PR: pool/vim#3", &pushed, &fixture.base_sha);
            let close_url = format!("{}/api/v1/repos/pool/systemd/issues/12", fixture.base_url);
            let close_answer = format!(
                r#"{{"number": 12, "title": "systemd", "body": "", "state": "closed", "user": {{"login": "alice"}}, "labels": [], "pull_request": {{"merged": {merged}}}, "repository": {{"full_name": "pool/systemd"}}}}"#
            );
            let http = FakeHttp::new()
                .with_get(&fixture.target_url(), &target)
                .with_get(&fixture.package_url("systemd", 12), &package)
                .with_patch(&fixture.target_url(), &target)
                .with_patch(&close_url, &close_answer);
            let options = remove_options(&["pool/systemd#12"], true);
            let result = client_at(&http, &fixture.base_url)
                .staging_remove(&options, &DryRun::new(false))
                .unwrap()
                .unwrap();
            assert!(
                result.closed.is_empty(),
                "merged={merged}: a merge or an earlier close is not a removal-close: {:?}",
                result.closed
            );
            assert!(
                result
                    .warnings
                    .iter()
                    .any(|line| line.contains("pool/systemd#12") && line.contains(warning)),
                "merged={merged}: the warning names the pull request: {:?}",
                result.warnings
            );
            assert_eq!(
                result.warnings.len(),
                1,
                "merged={merged}: only the skip warns: {:?}",
                result.warnings
            );
            assert_eq!(
                http.patch_calls().len(),
                1,
                "merged={merged}: only the body edit PATCHes, never the close"
            );
        }
    }

    #[test]
    fn staging_remove_two_references_to_one_package() {
        // Two package pull requests for one package share one
        // submodule: removing both drops it once, and the
        // retry after a failed body edit recovers both
        // references from the one pushed removal commit.
        let fixture = staging_remove_fixture(&["systemd"], &[]);
        let body = "PR: pool/systemd#12\nPR: pool/systemd#13";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let first = pr_json(12, "", &[], "alice");
        let second = pr_json(13, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &first)
            .with_get(&fixture.package_url("systemd", 13), &second)
            .with_patch_error(&fixture.target_url(), ErrorKind::ServerError);
        let options = remove_options(&["pool/systemd#12", "pool/systemd#13"], false);
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        assert_ne!(pushed, fixture.initial_head, "the removal was pushed");
        fixture.reject_pushes();
        let target = target_pr_json(body, &pushed, &fixture.base_sha);
        let edited = target_pr_json("", &pushed, &fixture.base_sha);
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &first)
            .with_get(&fixture.package_url("systemd", 13), &second)
            .with_patch(&fixture.target_url(), &edited);
        let result = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(result.commit, pushed);
        assert_eq!(fixture.head_branch_sha(), pushed);
        assert_eq!(result.removed.len(), 2);
    }

    #[test]
    fn staging_remove_retry_reverted_submodule_body_dropped() {
        // The base carries the gitlink, so the removal
        // reverts the submodule to its base commit and it
        // still stands afterwards. The body edit landed but
        // its answer was lost: the retry verifies the pushed
        // removal commit against the reverted gitlink and
        // finishes with no push.
        let fixture = staging_remove_fixture(&["systemd"], &["systemd"]);
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package)
            .with_patch_error(&fixture.target_url(), ErrorKind::ServerError);
        let options = remove_options(&["pool/systemd#12"], false);
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        assert_ne!(pushed, fixture.initial_head, "the revert was pushed");
        fixture.reject_pushes();
        let target = target_pr_json("PR: pool/vim#3", &pushed, &fixture.base_sha);
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package)
            .with_patch(&fixture.target_url(), &target);
        let result = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(result.commit, pushed);
        assert_eq!(fixture.head_branch_sha(), pushed);
    }

    #[test]
    fn staging_remove_refuses_unverified_removal_subject() {
        // A commit subject naming a removal is not a
        // recovery on its own: its parent never carried the
        // package's submodule, so nothing verifies and the
        // genuinely missing submodule still refuses.
        let fixture = staging_remove_fixture(&["vim"], &[]);
        let dir = TestTempDir::new("staging-remove-spoof");
        let head_repo = fixture.head_repo.to_string_lossy().into_owned();
        git(&dir.0, "clone", &["--quiet", &head_repo, "work"]).unwrap();
        let work = dir.0.join("work");
        git(&work, "config", &["--local", "user.name", "geectl"]).unwrap();
        git(
            &work,
            "config",
            &["--local", "user.email", "geectl@localhost"],
        )
        .unwrap();
        git(
            &work,
            "commit",
            &[
                "--quiet",
                "--allow-empty",
                "-m",
                "Remove package pull request pool/systemd#12",
            ],
        )
        .unwrap();
        git(
            &work,
            "push",
            &["--quiet", "origin", "HEAD:refs/heads/for/factory/group-1"],
        )
        .unwrap();
        let spoofed_head = fixture.head_branch_sha();
        assert_ne!(spoofed_head, fixture.initial_head);
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &spoofed_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], false);
        let err = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("unable to find a submodule"),
            "error: {err}"
        );
        assert_eq!(fixture.head_branch_sha(), spoofed_head);
        assert!(http.patch_calls().is_empty());
    }

    #[test]
    fn staging_remove_lagging_head_is_recoverable_conflict() {
        // The removal push lands, but the fresh read still
        // names the pre-push head and carries a concurrent
        // re-stage reference: the pre-push head proves
        // nothing about the branch, so the body edit and the
        // closing wait for a retry that reads the removal
        // commit as the head.
        let fixture = staging_remove_fixture(&["systemd"], &[]);
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let stale = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let restaged = target_pr_json(
            "PR: pool/systemd#12\nPR: pool/vim#3\nPR: pool/emacs#7",
            &fixture.initial_head,
            &fixture.base_sha,
        );
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get_sequence(&fixture.target_url(), &[&stale, &restaged])
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], true);
        let err = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        assert_ne!(pushed, fixture.initial_head, "the removal was pushed");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains(&pushed) && err.to_string().contains("retry"),
            "the lagging head is a recoverable conflict; error: {err}"
        );
        assert!(
            http.patch_calls().is_empty(),
            "neither the body edit nor the closing runs on a lagging head: {:?}",
            http.patch_calls()
        );
        // The retry reads the removal commit as the head and
        // finishes: the concurrent reference survives, the
        // removed reference drops, the package closes.
        fixture.reject_pushes();
        let target = target_pr_json(
            "PR: pool/systemd#12\nPR: pool/vim#3\nPR: pool/emacs#7",
            &pushed,
            &fixture.base_sha,
        );
        let edited = target_pr_json(
            "PR: pool/vim#3\nPR: pool/emacs#7",
            &pushed,
            &fixture.base_sha,
        );
        let close_url = format!("{}/api/v1/repos/pool/systemd/issues/12", fixture.base_url);
        let http = FakeHttp::new()
            .with_get_sequence(&fixture.target_url(), &[&target, &target, &edited])
            .with_get(&fixture.package_url("systemd", 12), &package)
            .with_patch(&fixture.target_url(), &edited)
            .with_patch(
                &close_url,
                r#"{"number": 12, "title": "systemd", "body": "", "state": "closed", "user": {"login": "alice"}, "labels": [], "repository": {"full_name": "pool/systemd"}}"#,
            );
        let result = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(result.commit, pushed);
        assert_eq!(result.closed.len(), 1);
        let patches = http.patch_calls();
        assert!(
            patches[0].1.contains("pool/emacs#7") && !patches[0].1.contains("pool/systemd#12"),
            "the retry preserves the concurrent reference; body: {}",
            patches[0].1
        );
    }

    #[test]
    fn staging_remove_duplicate_submodule_slots_all_removed() {
        // One package standing in two submodule slots: the
        // removal drops every slot, and the retry verifies
        // the pushed commit against both.
        let fixture = staging_remove_fixture_slots(
            &[("systemd", "systemd"), ("systemd-copy", "systemd")],
            &[],
        );
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], false);
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        assert_ne!(pushed, fixture.initial_head, "the removal was pushed");
        let tree = git(
            &fixture.head_repo,
            "ls-tree",
            &["-r", "refs/heads/for/factory/group-1"],
        )
        .unwrap();
        assert!(
            !tree
                .lines()
                .any(|line| line.ends_with("\tsystemd") || line.ends_with("\tsystemd-copy")),
            "both gitlinks are gone; tree: {tree}"
        );
        fixture.reject_pushes();
        let target = target_pr_json(body, &pushed, &fixture.base_sha);
        let edited = target_pr_json("PR: pool/vim#3", &pushed, &fixture.base_sha);
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package)
            .with_patch(&fixture.target_url(), &edited);
        let result = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(result.commit, pushed);
        assert_eq!(fixture.head_branch_sha(), pushed);
    }

    #[test]
    fn staging_remove_orphan_and_duplicate_path_sections_removed() {
        // Sections with no gitlink of their own — one
        // sharing the removed slot's path, one orphan at a
        // path with no gitlink at all — are removed with
        // the package; an unrelated section remains. The
        // pushed commit's .gitmodules is the proof:
        // checking gitlinks alone misses stale sections.
        let fixture = staging_remove_fixture_orphan_sections(
            &[("systemd", "systemd", "systemd"), ("vim", "vim", "vim")],
            &[],
            &[
                ("systemd-copy", "systemd", "systemd"),
                ("systemd-stale", "systemd-stale", "systemd"),
            ],
        );
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], false);
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        assert_ne!(pushed, fixture.initial_head, "the removal was pushed");
        let remaining = read_submodules_at(&fixture.head_repo, &pushed).unwrap();
        assert_eq!(
            remaining
                .iter()
                .map(|submodule| submodule.name.as_str())
                .collect::<Vec<_>>(),
            ["vim"],
            "only the unrelated section remains in the pushed .gitmodules"
        );
        assert!(
            gitlink_at(&fixture.head_repo, &pushed, "systemd")
                .unwrap()
                .is_none()
        );
        assert!(
            gitlink_at(&fixture.head_repo, &pushed, "vim")
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn staging_remove_dotted_sibling_section_survives() {
        // Removing `systemd` when a dotted sibling
        // `systemd.old` stands beside it: `git rm` drops
        // the `systemd` section, and the already-removed
        // check must not mistake the sibling's keys for
        // the target's and abort a valid removal. The
        // pushed .gitmodules keeps the sibling.
        let fixture = staging_remove_fixture_named_slots(
            &[
                ("systemd", "systemd", "systemd"),
                ("systemd.old", "systemd.old", "vim"),
                ("vim", "vim", "vim"),
            ],
            &[],
        );
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], false);
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        assert_ne!(pushed, fixture.initial_head, "the removal was pushed");
        let remaining = read_submodules_at(&fixture.head_repo, &pushed).unwrap();
        assert_eq!(
            remaining
                .iter()
                .map(|submodule| submodule.name.as_str())
                .collect::<Vec<_>>(),
            ["systemd.old", "vim"],
            "the dotted sibling section survives in the pushed .gitmodules"
        );
        assert!(
            gitlink_at(&fixture.head_repo, &pushed, "systemd")
                .unwrap()
                .is_none()
        );
        assert!(
            gitlink_at(&fixture.head_repo, &pushed, "systemd.old")
                .unwrap()
                .is_some()
        );
        let sibling = remaining
            .iter()
            .find(|submodule| submodule.name == "systemd.old")
            .expect("the sibling section remains");
        assert_eq!(sibling.path, "systemd.old");
        assert_eq!(sibling.url, "../../pool/vim");
    }

    #[test]
    fn staging_remove_duplicate_slots_revert_to_base() {
        // Both slots stand in the base too: the removal
        // reverts every slot to its base gitlink.
        let fixture = staging_remove_fixture_slots(
            &[("systemd", "systemd"), ("systemd-copy", "systemd")],
            &[("systemd", "systemd"), ("systemd-copy", "systemd")],
        );
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], false);
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        assert_ne!(pushed, fixture.initial_head, "the revert was pushed");
        for path in ["systemd", "systemd-copy"] {
            let head_gitlink = gitlink_at(&fixture.head_repo, &pushed, path).unwrap();
            let base_gitlink = gitlink_at(&fixture.head_repo, &fixture.base_sha, path).unwrap();
            assert_eq!(
                head_gitlink, base_gitlink,
                "{path} stands at its base gitlink"
            );
            assert!(head_gitlink.is_some(), "{path} still carries a gitlink");
        }
    }

    #[test]
    fn staging_remove_retry_refuses_partially_removed_duplicate_slots() {
        // A removal commit that dropped only the first of two
        // slots does not verify: the second gitlink still
        // stands, so a body that no longer names the package
        // is not a finished removal and nothing closes.
        let fixture = staging_remove_fixture_slots(
            &[("systemd", "systemd"), ("systemd-copy", "systemd")],
            &[],
        );
        let dir = TestTempDir::new("staging-remove-partial");
        let head_repo = fixture.head_repo.to_string_lossy().into_owned();
        git(&dir.0, "clone", &["--quiet", &head_repo, "work"]).unwrap();
        let work = dir.0.join("work");
        git(&work, "config", &["--local", "user.name", "geectl"]).unwrap();
        git(
            &work,
            "config",
            &["--local", "user.email", "geectl@localhost"],
        )
        .unwrap();
        git(&work, "rm", &["--quiet", "--", "systemd"]).unwrap();
        git(
            &work,
            "commit",
            &[
                "--quiet",
                "-m",
                "Remove package pull request pool/systemd#12",
            ],
        )
        .unwrap();
        git(
            &work,
            "push",
            &["--quiet", "origin", "HEAD:refs/heads/for/factory/group-1"],
        )
        .unwrap();
        let partial_head = fixture.head_branch_sha();
        assert_ne!(partial_head, fixture.initial_head);
        let target = target_pr_json("PR: pool/vim#3", &partial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], true);
        let err = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not referenced"), "error: {err}");
        assert_eq!(fixture.head_branch_sha(), partial_head);
        assert!(http.patch_calls().is_empty());
    }

    #[test]
    fn staging_remove_retry_refuses_orphan_section_left_behind() {
        // A removal commit that dropped the gitlink but
        // left a matching .gitmodules section behind does
        // not verify: stale metadata is not a finished
        // removal, so a body that no longer names the
        // package refuses and nothing closes.
        let fixture = staging_remove_fixture_orphan_sections(
            &[("systemd", "systemd", "systemd"), ("vim", "vim", "vim")],
            &[],
            &[("systemd-copy", "systemd", "systemd")],
        );
        let dir = TestTempDir::new("staging-remove-orphan");
        let head_repo = fixture.head_repo.to_string_lossy().into_owned();
        git(&dir.0, "clone", &["--quiet", &head_repo, "work"]).unwrap();
        let work = dir.0.join("work");
        git(&work, "config", &["--local", "user.name", "geectl"]).unwrap();
        git(
            &work,
            "config",
            &["--local", "user.email", "geectl@localhost"],
        )
        .unwrap();
        git(&work, "rm", &["--quiet", "--", "systemd"]).unwrap();
        git(
            &work,
            "commit",
            &[
                "--quiet",
                "-m",
                "Remove package pull request pool/systemd#12",
            ],
        )
        .unwrap();
        git(
            &work,
            "push",
            &["--quiet", "origin", "HEAD:refs/heads/for/factory/group-1"],
        )
        .unwrap();
        let partial_head = fixture.head_branch_sha();
        assert_ne!(partial_head, fixture.initial_head);
        let target = target_pr_json("PR: pool/vim#3", &partial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], true);
        let err = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not referenced"), "error: {err}");
        assert_eq!(fixture.head_branch_sha(), partial_head);
        assert!(http.patch_calls().is_empty());
    }

    #[test]
    fn staging_remove_revert_removes_section_base_does_not_record() {
        // The base carries the gitlink but no section; the
        // head added the section. Reverting the gitlink
        // removes the section too, and the unrelated
        // section remains.
        let fixture = staging_remove_fixture_base_gitlinks(
            &[("systemd", "systemd", "systemd"), ("vim", "vim", "vim")],
            &[],
            &[],
            &[("systemd", "systemd", "systemd")],
        );
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], false);
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        assert_ne!(pushed, fixture.initial_head, "the revert was pushed");
        let remaining = read_submodules_at(&fixture.head_repo, &pushed).unwrap();
        assert_eq!(
            remaining
                .iter()
                .map(|submodule| submodule.name.as_str())
                .collect::<Vec<_>>(),
            ["vim"],
            "only the unrelated section remains in the pushed .gitmodules"
        );
        assert_eq!(
            gitlink_at(&fixture.head_repo, &pushed, "systemd").unwrap(),
            gitlink_at(&fixture.head_repo, &fixture.base_sha, "systemd").unwrap(),
            "the gitlink stands at its base commit"
        );
    }

    #[test]
    fn staging_remove_revert_restores_drifted_section_url() {
        // The base section records another package; the
        // head drifted its URL to the removed package.
        // Reverting restores the base URL.
        let fixture = staging_remove_fixture_named_slots(
            &[("systemd", "systemd", "systemd"), ("vim", "vim", "vim")],
            &[("systemd", "systemd", "other")],
        );
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], false);
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        let remaining = read_submodules_at(&fixture.head_repo, &pushed).unwrap();
        let systemd = remaining
            .iter()
            .find(|submodule| submodule.name == "systemd")
            .expect("the base section remains");
        assert_eq!(systemd.url, "../../pool/other");
    }

    #[test]
    fn staging_remove_refuses_path_shared_with_other_package() {
        // Another package's slot shares the removed slot's
        // path: dropping the gitlink would orphan it, so
        // the removal refuses before pushing.
        let fixture = staging_remove_fixture_named_slots(
            &[("systemd", "systemd", "systemd"), ("vim", "systemd", "vim")],
            &[],
        );
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], true);
        let err = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("shared"), "error: {err}");
        assert_eq!(fixture.head_branch_sha(), fixture.initial_head);
        assert!(http.patch_calls().is_empty());
    }

    #[test]
    fn staging_remove_orphan_only_deletes_empty_gitmodules() {
        // Removing the only section, an orphan with no
        // gitlink, deletes .gitmodules instead of pushing
        // an empty file.
        let fixture = staging_remove_fixture_orphan_sections(
            &[],
            &[],
            &[("systemd-stale", "systemd-stale", "systemd")],
        );
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], false);
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        assert_ne!(pushed, fixture.initial_head, "the removal was pushed");
        let tree = git(
            &fixture.head_repo,
            "ls-tree",
            &["-r", "refs/heads/for/factory/group-1"],
        )
        .unwrap();
        assert!(
            !tree.lines().any(|line| line.ends_with("\t.gitmodules")),
            "no .gitmodules in the pushed tree; tree: {tree}"
        );
    }

    #[test]
    fn staging_remove_last_slot_deletes_empty_gitmodules() {
        // `git rm` dropping the last section leaves an
        // empty .gitmodules; the removal deletes it
        // instead of pushing an empty file.
        let fixture = staging_remove_fixture_named_slots(&[("systemd", "systemd", "systemd")], &[]);
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], false);
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        assert_ne!(pushed, fixture.initial_head, "the removal was pushed");
        let tree = git(
            &fixture.head_repo,
            "ls-tree",
            &["-r", "refs/heads/for/factory/group-1"],
        )
        .unwrap();
        assert!(
            !tree.lines().any(|line| line.ends_with("\t.gitmodules")),
            "no .gitmodules in the pushed tree; tree: {tree}"
        );
    }

    #[test]
    fn staging_remove_retry_refuses_shared_path_orphan() {
        // A removal commit that dropped a gitlink another
        // package's slot shared does not verify: the other
        // section stands orphaned while the body still
        // names it, so nothing closes.
        let fixture = staging_remove_fixture_named_slots(
            &[("systemd", "systemd", "systemd"), ("vim", "systemd", "vim")],
            &[],
        );
        let dir = TestTempDir::new("staging-remove-shared");
        let head_repo = fixture.head_repo.to_string_lossy().into_owned();
        git(&dir.0, "clone", &["--quiet", &head_repo, "work"]).unwrap();
        let work = dir.0.join("work");
        git(&work, "config", &["--local", "user.name", "geectl"]).unwrap();
        git(
            &work,
            "config",
            &["--local", "user.email", "geectl@localhost"],
        )
        .unwrap();
        git(&work, "rm", &["--quiet", "--", "systemd"]).unwrap();
        let _ = git_status(
            &work,
            "config",
            &["-f", ".gitmodules", "--remove-section", "submodule.systemd"],
        )
        .unwrap();
        git(
            &work,
            "config",
            &["-f", ".gitmodules", "submodule.vim.path", "systemd"],
        )
        .unwrap();
        git(
            &work,
            "config",
            &["-f", ".gitmodules", "submodule.vim.url", "../../pool/vim"],
        )
        .unwrap();
        git(&work, "add", &["--", ".gitmodules"]).unwrap();
        git(
            &work,
            "commit",
            &[
                "--quiet",
                "-m",
                "Remove package pull request pool/systemd#12",
            ],
        )
        .unwrap();
        git(
            &work,
            "push",
            &["--quiet", "origin", "HEAD:refs/heads/for/factory/group-1"],
        )
        .unwrap();
        let partial_head = fixture.head_branch_sha();
        assert_ne!(partial_head, fixture.initial_head);
        let target = target_pr_json("PR: pool/vim#3", &partial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], true);
        let err = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not referenced"), "error: {err}");
        assert_eq!(fixture.head_branch_sha(), partial_head);
        assert!(http.patch_calls().is_empty());
    }

    #[test]
    fn reconcile_gitmodules_section_restores_and_unsets_branch() {
        // A drifted branch restores to the base branch; a
        // branch the base does not record unsets, dotted
        // name included.
        let dir = TestTempDir::new("staging-reconcile-branch");
        std::fs::write(
            dir.0.join(".gitmodules"),
            "[submodule \"systemd.old\"]\n\tpath = systemd\n\turl = ../../pool/other\n\tbranch = drifted\n",
        )
        .unwrap();
        let slot = Submodule {
            branch: Some("drifted".to_string()),
            name: "systemd.old".to_string(),
            path: "systemd".to_string(),
            url: "../../pool/other".to_string(),
        };
        let base = Submodule {
            branch: Some("stable".to_string()),
            ..slot.clone()
        };
        reconcile_gitmodules_section(&dir.0, &slot, &[base]).unwrap();
        let read = read_submodules(&dir.0).unwrap();
        assert_eq!(read[0].branch.as_deref(), Some("stable"));
        let slot = Submodule {
            branch: Some("stable".to_string()),
            ..slot
        };
        let base = Submodule {
            branch: None,
            ..slot.clone()
        };
        reconcile_gitmodules_section(&dir.0, &slot, &[base]).unwrap();
        let read = read_submodules(&dir.0).unwrap();
        assert_eq!(read[0].branch, None);
        assert_eq!(read[0].name, "systemd.old");
    }

    #[test]
    fn parse_submodules_refuses_duplicate_keys_but_reads_split_sections() {
        // A split section records each key once and reads
        // as one submodule.
        let split = "submodule.vim.path\nvim\0submodule.vim.url\n../../pool/vim\0";
        let submodules = parse_submodules(split).unwrap();
        assert_eq!(submodules.len(), 1);
        assert_eq!(submodules[0].path, "vim");
        // Extra keys on a complete slot read as that slot.
        let extra = "submodule.vim.path\nvim\0submodule.vim.url\n../../pool/vim\0submodule.vim.update\nnone\0";
        assert_eq!(parse_submodules(extra).unwrap().len(), 1);
        // Any repeated key for one name refuses, whichever
        // key repeats: the earlier entry would collapse
        // into the later one.
        // An incomplete section refuses whichever half is
        // missing: it cannot be attributed to a package.
        // A section carrying no complete slot refuses
        // whichever shape it takes: branch-only, extra
        // keys only, valueless keys, empty values.
        for list in [
            "submodule.vim.path\nvim\0",
            "submodule.vim.url\n../../pool/vim\0",
            "submodule.vim.branch\nmain\0",
            "submodule.vim.update\nnone\0",
            "submodule.vim.path\0submodule.vim.url\0",
            "submodule.vim.path\n\0submodule.vim.url\n../../pool/vim\0",
            "submodule.vim.path\nvim\0submodule.vim.url\n\0",
        ] {
            let err = parse_submodules(list).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.to_string().contains("incomplete"), "error: {err}");
        }
        for list in [
            "submodule.vim.path\nvim\0submodule.vim.path\nvim-copy\0submodule.vim.url\n../../pool/vim\0",
            "submodule.vim.path\nvim\0submodule.vim.url\n../../pool/vim\0submodule.vim.url\n../../pool/vim-copy\0",
            "submodule.vim.path\nvim\0submodule.vim.url\n../../pool/vim\0submodule.vim.branch\na\0submodule.vim.branch\nb\0",
        ] {
            let err = parse_submodules(list).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
            assert!(err.to_string().contains("duplicate"), "error: {err}");
        }
    }

    #[test]
    fn staging_remove_refuses_same_name_duplicate_slots() {
        // Two slots sharing one submodule name at different
        // paths: git config records both, but a name-keyed
        // read keeps only the last, so the shadowed gitlink
        // would stay staged unverified. The removal refuses
        // before pushing anything.
        let fixture = staging_remove_fixture_named_slots(
            &[
                ("systemd", "systemd", "systemd"),
                ("systemd", "systemd-copy", "systemd"),
            ],
            &[],
        );
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], true);
        let err = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("duplicate") && err.to_string().contains("systemd"),
            "error names the duplicate submodule entry: {err}"
        );
        assert_eq!(
            fixture.head_branch_sha(),
            fixture.initial_head,
            "nothing was pushed"
        );
        assert!(http.patch_calls().is_empty());
    }

    #[test]
    fn staging_remove_does_not_close_restaged_reference() {
        // The body edit lands, but the target names the
        // removed package again before the closing: the
        // package stands re-staged, so it stays open.
        let fixture = staging_remove_fixture(&["systemd"], &[]);
        let body = "PR: pool/systemd#12\nPR: pool/vim#3";
        let target = target_pr_json(body, &fixture.initial_head, &fixture.base_sha);
        let package = pr_json(12, "", &[], "alice");
        let http = FakeHttp::new()
            .with_get(&fixture.target_url(), &target)
            .with_get(&fixture.package_url("systemd", 12), &package);
        let options = remove_options(&["pool/systemd#12"], true);
        client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap_err();
        let pushed = fixture.head_branch_sha();
        fixture.reject_pushes();
        let target = target_pr_json(body, &pushed, &fixture.base_sha);
        let restaged = target_pr_json(body, &pushed, &fixture.base_sha);
        let edited = target_pr_json("PR: pool/vim#3", &pushed, &fixture.base_sha);
        let close_url = format!("{}/api/v1/repos/pool/systemd/issues/12", fixture.base_url);
        let http = FakeHttp::new()
            .with_get_sequence(&fixture.target_url(), &[&target, &target, &restaged])
            .with_get(&fixture.package_url("systemd", 12), &package)
            .with_patch(&fixture.target_url(), &edited)
            .with_patch(
                &close_url,
                r#"{"number": 12, "title": "systemd", "body": "", "state": "closed", "user": {"login": "alice"}, "labels": [], "repository": {"full_name": "pool/systemd"}}"#,
            );
        let result = client_at(&http, &fixture.base_url)
            .staging_remove(&options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert!(result.closed.is_empty(), "the re-staged package stays open");
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.contains("pool/systemd#12")),
            "warnings: {:?}",
            result.warnings
        );
        assert_eq!(
            result.warnings.len(),
            1,
            "only the re-staged reference warns: {:?}",
            result.warnings
        );
    }

    #[test]
    fn staging_group_into_existing_preserves_concurrent_target_reference() {
        // A reference added to the target after its first
        // read survives the grouping edit: the PATCH is built
        // from the re-read body.
        let source = pr_json(1, "PR: pool/systemd#12", &["staging/Backlog"], "alice");
        let target = pr_json(9, "PR: pool/vim#3", &["staging/Backlog"], "alice");
        let concurrent = pr_json(
            9,
            "PR: pool/vim#3\nPR: pool/emacs#7",
            &["staging/Backlog"],
            "alice",
        );
        let edited = pr_json(
            9,
            "PR: pool/vim#3\nPR: pool/emacs#7\nPR: pool/systemd#12",
            &["staging/Backlog", "staging/In Progress"],
            "alice",
        );
        // After the Backlog label removal the target carries
        // only In Progress: the removal verification, the
        // final re-read, and the discoverability re-read all
        // answer that state. The edit and the label add use
        // their mutation responses, so no GET answers the
        // pre-removal state.
        let grouped = pr_json(
            9,
            "PR: pool/vim#3
PR: pool/emacs#7
PR: pool/systemd#12",
            &["staging/In Progress"],
            "alice",
        );
        let http = FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/1",
                &source,
            )
            .with_get_sequence(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/9",
                &[&target, &concurrent, &grouped, &grouped, &grouped],
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/9",
                &edited,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/labels?page=1&limit=50",
                r#"[{"id": 11, "name": "staging/Backlog"}, {"id": 12, "name": "staging/In Progress"}]"#,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/issues/9/labels",
                r#"[{"id": 11, "name": "staging/Backlog"}, {"id": 12, "name": "staging/In Progress"}]"#,
            )
            .with_delete(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/issues/9/labels/11",
                "",
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/issues/1",
                r#"{"number": 1, "title": "staging 1", "body": "", "state": "closed", "user": {"login": "alice"}, "labels": [], "repository": {"full_name": "openSUSE/Factory"}}"#,
            );
        let options = StagingGroupOptions {
            sources: vec![StagingPrRef::parse("openSUSE/Factory#1").unwrap()],
            target: Some(StagingPrRef::parse("openSUSE/Factory#9").unwrap()),
            ..Default::default()
        };
        let result = client(&http)
            .staging_group(&options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(result.closed.len(), 1);
        assert!(
            result.warnings.is_empty(),
            "the Backlog removal verification must not warn: {:?}",
            result.warnings
        );
        let patches = http.patch_calls();
        assert!(
            patches[0].1.contains("pool/emacs#7") && patches[0].1.contains("pool/systemd#12"),
            "the concurrent target reference survives; body: {}",
            patches[0].1
        );
    }

    fn group_branch_http(group_sha: &str) -> FakeHttp {
        let sha = "cccccccccccccccccccccccccccccccccccccccc";
        let source = pr_json(1, "PR: pool/systemd#12", &[STAGING_BACKLOG_LABEL], "alice");
        let repo = r#"{"owner": {"login": "openSUSE"}, "name": "Factory", "full_name": "openSUSE/Factory", "parent": null, "default_branch": "factory", "private": false, "clone_url": "x", "ssh_url": "y", "permissions": {"admin": false, "push": true, "pull": true}}"#;
        let branch = |name: &str, id: &str| {
            format!(
                r#"{{"name": "{name}", "commit": {{"id": "{id}", "message": "base"}}, "protected": false}}"#
            )
        };
        let target = pr_json(
            9,
            "PR: pool/systemd#12",
            &[STAGING_IN_PROGRESS_LABEL],
            "alice",
        );
        FakeHttp::new()
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/1",
                &source,
            )
            .with_get("https://src.opensuse.org/api/v1/repos/openSUSE/Factory", repo)
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/branches/factory",
                &branch("factory", sha),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/branches/for%2Ffactory%2Fgroup-1",
                &branch("for/factory/group-1", group_sha),
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/labels?page=1&limit=50",
                r#"[{"id": 12, "name": "staging/In Progress"}]"#,
            )
            .with_get(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls/9",
                &target,
            )
            .with_post(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/pulls",
                &target
                    .replace("staging 9", "Update packages: systemd")
                    .replace(
                        r#""id": 1, "name": "staging/In Progress""#,
                        r#""id": 12, "name": "staging/In Progress""#,
                    )
                    .replace("alice:for/factory/group-1", "for/factory/group-1")
                    .replace("alice/Factory", "openSUSE/Factory"),
            )
            .with_patch(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/issues/1",
                r#"{"number": 1, "title": "staging 1", "body": "", "state": "closed", "user": {"login": "alice"}, "labels": [], "repository": {"full_name": "openSUSE/Factory"}}"#,
            )
    }

    #[test]
    fn staging_group_new_target_reuses_verified_group_branch() {
        // A previous grouping cut the group branch at the
        // target branch head and then failed creating the
        // pull request: the retry reuses that verified branch
        // instead of refusing it as already existing.
        let http = group_branch_http("cccccccccccccccccccccccccccccccccccccccc");
        let options = StagingGroupOptions {
            sources: vec![StagingPrRef::parse("openSUSE/Factory#1").unwrap()],
            fork_branch: Some("for/factory/group-1".to_string()),
            ..Default::default()
        };
        let result = client(&http)
            .staging_group(&options, &DryRun::new(false))
            .unwrap()
            .unwrap();
        assert!(result.created);
        assert_eq!(result.target.number, 9);
        assert_eq!(result.closed.len(), 1);
        assert!(
            result.warnings.is_empty(),
            "warnings: {:?}",
            result.warnings
        );
        let posts = http.post_calls();
        assert_eq!(
            posts.len(),
            1,
            "only the pull-request create posts: {posts:?}"
        );
        assert!(
            posts[0].1.contains("for/factory/group-1"),
            "the create names the reused branch; body: {}",
            posts[0].1
        );
    }

    #[test]
    fn staging_group_new_target_refuses_group_branch_at_another_commit() {
        // A group branch standing at another commit is a
        // genuine conflict, not a retry: refuse it and create
        // nothing.
        let http = group_branch_http("dddddddddddddddddddddddddddddddddddddddd");
        let options = StagingGroupOptions {
            sources: vec![StagingPrRef::parse("openSUSE/Factory#1").unwrap()],
            fork_branch: Some("for/factory/group-1".to_string()),
            ..Default::default()
        };
        let err = client(&http)
            .staging_group(&options, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("for/factory/group-1"),
            "error: {err}"
        );
        assert!(http.post_calls().is_empty());
    }
}
