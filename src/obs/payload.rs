use super::action_tag_type;
use super::changelog_names_cve;
use super::common::parse_obsinfo_commit;
use super::maintenance::refuse_delete_of_devel_package;
use super::parse_request_ids_with_targets;
use super::request_block_matches_action;
use super::valid_attribute_name;
use super::validate_request_id;
use super::ActionShape;
use super::ActionTarget;
use super::CveId;
use super::DirectoryListing;
use super::DryRun;
use super::ObsClient;
use super::Request;
use super::RequestAction;
use super::RequestSearch;
use super::RequestState;
use super::FACTORY_PROJECT;
use crate::auth::OBS_CREDENTIALS_HINT;
use crate::debug::{flatten_one_line, strip_terminal_controls, Debug};
use crate::error::ErrorKind;
use crate::error::GeectlError;
use crate::local_build::{local_build_for_check, UrlDownloader};
use crate::maintainership::Maintainership;
use crate::obs_name::{is_home_project, is_plausible_devel_target, valid_obs_name};
use crate::pull_request::{
    open_obs_submissions, package_repo_scmsync, OpenPrReader, OpenSubmission,
};
use crate::spec::{parse_spec, SpecInfo};
use crate::text::has_suffix_ci;
use crate::validators::{
    has_pending_url_downloads, partition_findings, refuse_for_missing_podman, target_kind_for,
    EffectivePackage, Finding, ListingCommitted, ValidationCtx, ValidatorRegistry, ValidatorReport,
};
use crate::xml::xml_escape;
use std::cell::RefCell;
use std::collections::HashMap;
use std::collections::HashSet;
use unicode_segmentation::UnicodeSegmentation;

/// What OBS does with the source branch when a submit request is
/// accepted. The values are exactly the server's
/// `BsRequestAction::VALID_SOURCEUPDATE_OPTIONS`; anything else is
/// refused by the server at creation, so this enum is the only way to
/// name one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceUpdate {
    /// Delete the source package on accept (and the source project
    /// with it, when it was its last package and it is not a
    /// top-level `home:<user>` project). This is the default for a
    /// home source: the branch dies when its request lands, like a
    /// GitHub head branch on merge, so accepted branches never pile
    /// up as leftovers. Any other source is refused this value when
    /// filed (see [`SrPayload::check_cleanup_scope`]).
    #[default]
    Cleanup,
    /// Keep the source package, updated to the accepted state. This
    /// is what [`SrPayload::without_cleanup`] selects. It renders
    /// as no `<options>` element at all — except from the filer's
    /// branch project for the target, where the explicit
    /// `<sourceupdate>update</sourceupdate>` is kept: the server
    /// backfills `cleanup` for an omitted value there. See
    /// [`SrPayload::to_xml_for_filer`] for the full rule.
    Update,
    /// Leave the source package untouched on accept.
    NoUpdate,
}

impl SourceUpdate {
    /// The server's spelling of this value, as it appears in
    /// `<sourceupdate>`.
    pub fn as_str(&self) -> &'static str {
        match self {
            SourceUpdate::Cleanup => "cleanup",
            SourceUpdate::Update => "update",
            SourceUpdate::NoUpdate => "noupdate",
        }
    }
}

/// The validated submit-request payload: where the change comes from,
/// where it goes, what it says, and the one `.changes` entry it carries.
///
/// The `.changes` entry is not part of the OBS request XML (it lives
/// in the package's `.changes` file, in the branch); it is carried
/// here so the filing step can log the complete submission and the
/// caller can validate the changelog rules before anything is filed.
///
/// The description follows the guide's SR message format
/// (`references/request-text.md` "SR and PR messages"): one headline
/// of at most 160 characters of prose (`Update <pkg> to <ver>: <what
/// changes>`), then `- ` lines for staging, needs, and rebuilds. The
/// library validates the description lengths
/// ([`SrPayload::validate_semantics`]): at most 160 characters of
/// prose, `- ` lines of at most 100 characters, 1000 characters in
/// all. A forwarded description does not count geectl's own
/// forwarding line — see [`ForwardedDescription`].
///
/// Branch cleanup is the default for a home source: the payload
/// carries `opt_sourceupdate="cleanup"`, so OBS deletes the source
/// branch on accept. Cleanup applies to home projects only, so a
/// caller whose branch must survive — a forward from a devel
/// project, where the source is a package that must keep existing —
/// opts out with [`SrPayload::without_cleanup`] (see
/// [`SourceUpdate::Update`] for how the omission renders).
///
/// The fields are private: a payload can only be built through
/// [`SrPayload::new`], so a struct literal cannot bypass the
/// validation below. Read them through the accessors; [`SrFiling`]
/// re-validates the semantics on the filing path as well.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrPayload {
    /// The project the change comes from (the branch, e.g.
    /// `home:scarabeus_iv`).
    source_project: String,
    /// The package in the source project.
    source_package: String,
    /// The project the SR targets: the devel project, or
    /// `openSUSE:Factory` when the source is the recorded devel
    /// project and package — the filing path verifies the Factory
    /// case live against the target package meta, for a direct
    /// filing and a forward alike. A forward payload targets the
    /// link parent instead — see [`SrPayload::new_forward`].
    target_project: String,
    /// The package in the target project.
    target_package: String,
    /// The SR description text (the human-readable summary): the
    /// caller's own text, or a forwarded description geectl itself
    /// built ([`ForwardedDescription`]) — the variant carries the
    /// exemption's provenance, so a plain `&str` can never carry it.
    description: RequestDescription,
    /// The one `.changes` entry for this submission.
    changes_entry: String,
    /// The CVEs this submission claims to fix. The `.changes` entry
    /// must name each of them (see [`changelog_names_cve`]).
    cves: Vec<CveId>,
    /// What OBS does with the source branch when this request is
    /// accepted. The default is [`SourceUpdate::Cleanup`] for a home
    /// source: the branch dies on accept, so accepted branches never
    /// pile up as leftovers. See [`SrPayload::without_cleanup`] for
    /// the opt-out.
    source_update: SourceUpdate,
}

/// The SR message length caps (`references/request-text.md` "SR and
/// PR messages", as the harness guard enforces them): the headline
/// — the first line — at most 160 characters, `- ` lines of at
/// most 100 characters, 1000 characters in all. A line counts
/// trimmed, so leading spaces cannot smuggle a list line past its
/// cap; lengths count grapheme clusters, not bytes or scalar values:
/// what a reviewer sees is what is capped.
const MAX_REQUEST_HEADLINE_CHARS: usize = 160;
/// The longest a `- ` list line of an SR description may be, in
/// characters.
const MAX_REQUEST_LIST_LINE_CHARS: usize = 100;
/// The longest an SR description may be in all, in characters.
const MAX_REQUEST_TEXT_CHARS: usize = 1000;

/// A forwarding line geectl itself built: the one line that opens a
/// forwarded description. Only the forward builders construct one —
/// [`ObsClient::forward_request`] for an OBS request,
/// `gitea_forward_inputs` for a merged Gitea pull request — so a
/// caller-supplied `&str` can never carry the length exemption: the
/// exemption's provenance lives in this type, not in a `bool` on the
/// payload. The line is one of two spellings, and only these two:
/// `Forwarded request #<id> from <creator>` (OBS) or `Forwarded
/// Gitea pull request <owner>/<repo>#<number> from <creator>`
/// (Gitea). The parts arrive already resolved by the builder; the
/// shape is re-checked where the line is stripped (see
/// [`is_forward_prefix`]), so a malformed line is never exempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardLine {
    text: String,
}

impl ForwardLine {
    /// The OBS forwarding line for accepted request `id` filed by
    /// `creator`.
    pub fn for_request(id: u64, creator: &str) -> Self {
        ForwardLine {
            text: format!("Forwarded request #{id} from {creator}"),
        }
    }

    /// The Gitea forwarding line for pull request `owner`/`repo`
    /// `number` merged by `creator`.
    pub fn for_gitea_pull_request(owner: &str, repo: &str, number: u64, creator: &str) -> Self {
        ForwardLine {
            text: format!("Forwarded Gitea pull request {owner}/{repo}#{number} from {creator}"),
        }
    }

    /// The line's text.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The forwarded description this line opens: the line, a blank
    /// line, then `body` — or the line alone when the body is blank.
    /// A blank body forwards the line alone, like a merged pull
    /// request with no body and no title.
    pub fn with_body(&self, body: &str) -> ForwardedDescription {
        ForwardedDescription {
            text: if body.trim().is_empty() {
                self.text.clone()
            } else {
                format!("{}\n\n{body}", self.text)
            },
        }
    }
}

/// A forwarded description: geectl's own forwarding line plus the
/// original text. Only [`ForwardLine::with_body`] constructs one, so
/// only a line a forward builder built can open one — a plain `&str`
/// can never carry the length exemption.
///
/// The exemption set is exactly this: the one leading line, in
/// either spelling (see [`ForwardLine`]), and the blank lines after
/// it — framing, not the request's headline. One line only: a
/// chained forward's inner wrapper line is caller text, so it counts
/// as prose (see
/// `description_lengths_forward_of_forward_inner_wrapper_counts_as_prose`).
/// The strip itself re-checks the line's shape (see
/// [`is_forward_prefix`]), so a malformed line is never exempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardedDescription {
    text: String,
}

impl ForwardedDescription {
    /// The description's text.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

/// The description a submit request files: the caller's own text, or
/// a forwarded description geectl itself built. The variant is the
/// exemption's provenance: only [`SrPayload::new_forward`] builds the
/// forwarded variant, and it takes a [`ForwardedDescription`], so a
/// plain `&str` can never arrive exempt.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RequestDescription {
    Plain(String),
    Forwarded(ForwardedDescription),
}

impl RequestDescription {
    fn as_str(&self) -> &str {
        match self {
            RequestDescription::Plain(text) => text,
            RequestDescription::Forwarded(description) => description.as_str(),
        }
    }
}

/// Refuse a description whose lengths break the guide's message
/// caps: a headline over 160 characters, a `- ` line over 100
/// characters, or over 1000 characters in all. The text counts as
/// given: a caller-supplied line that merely looks like a
/// forwarding line is not exempt, so it cannot smuggle text past
/// the caps. For a forwarded description, whose leading line geectl
/// itself built, use [`validate_forwarded_description_lengths`].
/// `noun` names what is being refused — `SR description` for a
/// submit request, `maintenance incident description` for an
/// incident — so the error names the text it refuses.
pub(crate) fn validate_description_lengths(
    description: &str,
    noun: &str,
) -> Result<(), GeectlError> {
    let lines: Vec<&str> = description.trim().lines().map(str::trim).collect();
    check_description_lengths(&lines, noun)
}

/// Refuse a forwarded description whose lengths break the guide's
/// message caps, not counting geectl's own forwarding line: a
/// forwarded description opens with the line geectl itself builds
/// (see [`ForwardLine`]), and that line — and the blank lines after
/// it — are framing, not the request's headline. Only the line geectl
/// built is exempt: the strip happens here, at the forward call
/// sites, never on caller-supplied text. `noun` names what is being
/// refused (see [`validate_description_lengths`]).
pub(crate) fn validate_forwarded_description_lengths(
    description: &str,
    noun: &str,
) -> Result<(), GeectlError> {
    let mut lines: Vec<&str> = description.trim().lines().map(str::trim).collect();
    if lines.first().is_some_and(|first| is_forward_prefix(first)) {
        lines.remove(0);
        while lines.first().is_some_and(|line| line.is_empty()) {
            lines.remove(0);
        }
    }
    check_description_lengths(&lines, noun)
}

/// The length checks [`validate_description_lengths`] runs over the
/// lines of a description: the headline — the first line — at most
/// 160 characters, `- ` lines of at most 100 characters, 1000
/// characters in all. Lines arrive trimmed, so a `- ` line is
/// recognised wherever it sits and its length counts without
/// padding; lengths count grapheme clusters, not bytes or scalar
/// values. A description
/// that opens with a `- ` line has no headline, so the headline
/// cap does not apply to it. `noun` names what is being refused.
fn check_description_lengths(lines: &[&str], noun: &str) -> Result<(), GeectlError> {
    if let Some(headline) = lines.first() {
        if !headline.starts_with("- ") {
            let headline_len = headline.graphemes(true).count();
            if headline_len > MAX_REQUEST_HEADLINE_CHARS {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "{noun} headline has {headline_len} characters, over the 160-character headline limit"
                    ),
                ));
            }
        }
    }
    let longest_list = lines
        .iter()
        .filter(|line| line.starts_with("- "))
        .map(|line| line.graphemes(true).count())
        .max()
        .unwrap_or(0);
    if longest_list > MAX_REQUEST_LIST_LINE_CHARS {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "{noun} has a {longest_list}-character \"- \" line, over the 100-character limit"
            ),
        ));
    }
    let total_len = lines.join("\n").trim().graphemes(true).count();
    if total_len > MAX_REQUEST_TEXT_CHARS {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("{noun} is {total_len} characters, over the 1000-character limit"),
        ));
    }
    Ok(())
}

/// Whether a line is a forwarding line geectl itself builds, in
/// either spelling: `Forwarded request #<id> from <creator>` (OBS)
/// or `Forwarded Gitea pull request <owner>/<repo>#<number> from
/// <creator>` (Gitea). Each spelling needs its literal prefix, a
/// numeric id or number, ` from `, and a non-empty creator; the
/// Gitea owner and repo names carry no whitespace, `/`, or `#`
/// beyond the one separator each. One helper covers both spellings,
/// so a spelling cannot be recognised in one place and missed in
/// another. The full exemption set — this line, and only this line —
/// is listed on [`ForwardedDescription`].
fn is_forward_prefix(line: &str) -> bool {
    if let Some(rest) = line.strip_prefix("Forwarded request #") {
        let Some((id, creator)) = rest.split_once(" from ") else {
            return false;
        };
        return !id.is_empty()
            && id.chars().all(|c| c.is_ascii_digit())
            && !creator.trim().is_empty();
    }
    let Some(rest) = line.strip_prefix("Forwarded Gitea pull request ") else {
        return false;
    };
    let Some((repo, creator)) = rest.split_once(" from ") else {
        return false;
    };
    let Some((owner, name_and_number)) = repo.split_once('/') else {
        return false;
    };
    let Some((name, number)) = name_and_number.split_once('#') else {
        return false;
    };
    !owner.is_empty()
        && !owner
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '#')
        && !name.is_empty()
        && !name
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '#')
        && !number.is_empty()
        && number.chars().all(|c| c.is_ascii_digit())
        && !creator.trim().is_empty()
}

impl SrPayload {
    /// Build and validate a payload. Every name must be a valid OBS
    /// project/package name, the description and `.changes` entry must
    /// be non-empty, and the `.changes` entry must name every CVE in
    /// `cves`. The description keeps the guide's message lengths: the
    /// headline at most 160 characters, `- ` lines of at most 100
    /// characters, 1000 characters in all. A Factory target is
    /// allowed here; the filing path
    /// verifies live that the source is the recorded devel project
    /// and package of the target. The payload carries
    /// `opt_sourceupdate="cleanup"` by default for a home source, so
    /// OBS deletes the source branch on accept; a non-home source is
    /// refused cleanup at filing and must use [`SrPayload::without_cleanup`].
    /// Returns Err instead of building
    /// a payload that could not be filed, except a Factory target
    /// whose devel check runs at filing.
    pub fn new(
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
        description: &str,
        changes_entry: &str,
        cves: &[CveId],
    ) -> Result<Self, GeectlError> {
        let payload = SrPayload {
            source_project: source_project.to_string(),
            source_package: source_package.to_string(),
            target_project: target_project.to_string(),
            target_package: target_package.to_string(),
            description: RequestDescription::Plain(description.to_string()),
            changes_entry: changes_entry.to_string(),
            cves: cves.to_vec(),
            source_update: SourceUpdate::default(),
        };
        payload.validate_semantics()?;
        // The payload must render to well-formed XML, or it is not a
        // payload at all — check now, not at filing time.
        payload.validate_xml()?;
        Ok(payload)
    }

    /// Build and validate a forward payload: a submit request whose
    /// target is the link parent of a devel-project package. A
    /// Factory target is permitted here exactly as for a direct
    /// filing — when the source is the recorded devel project and
    /// package of the target, or when the target records no devel
    /// project at all — and the filing path verifies that
    /// live against the target package meta, like any direct filing
    /// (see [`SrPayload::new`]). There is no forward-only Factory
    /// bypass: the regular constructor permits the same target.
    /// [`SrFiling::file`] re-runs the same semantic checks on the
    /// filing path, so a forward payload is validated there too.
    /// The description is the forwarded description — geectl's own
    /// forwarding line plus the original (see
    /// [`ForwardedDescription`]); that line is framing, not the
    /// headline, so it is not counted towards the length caps.
    /// the `.changes` entry is the original description unless the
    /// caller passes an override. The caller opts out of cleanup
    /// with [`SrPayload::without_cleanup`] — a forward must not
    /// delete the devel package on accept, and filing refuses
    /// cleanup from a non-home source.
    pub fn new_forward(
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
        description: &ForwardedDescription,
        changes_entry: &str,
        cves: &[CveId],
    ) -> Result<Self, GeectlError> {
        let payload = SrPayload {
            source_project: source_project.to_string(),
            source_package: source_package.to_string(),
            target_project: target_project.to_string(),
            target_package: target_package.to_string(),
            description: RequestDescription::Forwarded(description.clone()),
            changes_entry: changes_entry.to_string(),
            cves: cves.to_vec(),
            source_update: SourceUpdate::default(),
        };
        payload.validate_semantics()?;
        // The payload must render to well-formed XML, or it is not a
        // payload at all — check now, not at filing time.
        payload.validate_xml()?;
        Ok(payload)
    }

    /// The semantic checks [`SrPayload::new`] runs: every name must
    /// be a valid OBS project/package name, the description and
    /// `.changes` entry must be non-empty, and the `.changes` entry
    /// must name every CVE in `cves`. The description keeps the
    /// guide's message lengths: the headline at most 160 characters,
    /// `- ` lines of at most 100 characters, 1000 characters in all.
    /// A Factory target passes here:
    /// the rule is that Factory takes submissions only from the
    /// recorded devel project and package, or when the target
    /// records no devel project at all, and that needs a live
    /// read of the target package meta, so the filing path checks
    /// it ([`SrFiling::file`]). [`SrFiling::file`] runs the same
    /// checks again on the filing path, so a payload that reaches
    /// filing is validated there too, not only at construction.
    pub fn validate_semantics(&self) -> Result<(), GeectlError> {
        for (label, value) in [
            ("source project", self.source_project.as_str()),
            ("target project", self.target_project.as_str()),
        ] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS project name for {label}: {value:?}"),
                ));
            }
        }
        for (label, value) in [
            ("source package", self.source_package.as_str()),
            ("target package", self.target_package.as_str()),
        ] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS package name for {label}: {value:?}"),
                ));
            }
        }
        if self.description.as_str().trim().is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "SR description must not be empty",
            ));
        }
        match &self.description {
            RequestDescription::Forwarded(description) => {
                validate_forwarded_description_lengths(description.as_str(), "SR description")?;
            }
            RequestDescription::Plain(description) => {
                validate_description_lengths(description, "SR description")?;
            }
        }
        if self.changes_entry.trim().is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "SR .changes entry must not be empty",
            ));
        }
        for cve in &self.cves {
            if !changelog_names_cve(&self.changes_entry, cve) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "the .changes entry does not name {cve}, which this submission claims to fix"
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Refuse a cleanup value on a non-home source: cleanup deletes
    /// the source package on accept and applies to home projects
    /// only. This runs on the filing path, not at
    /// construction — a caller builds the payload with the default
    /// and then opts out with [`SrPayload::without_cleanup`], so a
    /// constructor-time refusal would make the opt-out unreachable
    /// for a non-home source. The filing path runs it before
    /// anything files, live and dry-run alike, so a plan never
    /// prints "would file" for a filing this refuses.
    pub fn check_cleanup_scope(&self) -> Result<(), GeectlError> {
        if self.source_update == SourceUpdate::Cleanup && !is_home_project(&self.source_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "cannot file a submit request with cleanup from {}: cleanup deletes the source package on accept and applies to home projects only; file with --without-cleanup to keep the source",
                    self.source_project
                ),
            ));
        }
        Ok(())
    }

    /// The project the change comes from (the branch).
    pub fn source_project(&self) -> &str {
        &self.source_project
    }

    /// The package in the source project.
    pub fn source_package(&self) -> &str {
        &self.source_package
    }

    /// The project the SR targets: the devel project, or
    /// openSUSE:Factory when the source is the recorded devel
    /// project and package.
    pub fn target_project(&self) -> &str {
        &self.target_project
    }

    /// The package in the target project.
    pub fn target_package(&self) -> &str {
        &self.target_package
    }

    /// The SR description text (the human-readable summary).
    pub fn description(&self) -> &str {
        self.description.as_str()
    }

    /// The one `.changes` entry for this submission.
    pub fn changes_entry(&self) -> &str {
        &self.changes_entry
    }

    /// The CVEs this submission claims to fix.
    pub fn cves(&self) -> &[CveId] {
        &self.cves
    }

    /// What OBS does with the source branch when this request is
    /// accepted.
    pub fn source_update(&self) -> SourceUpdate {
        self.source_update
    }

    /// Opt out of the default branch cleanup: the source branch is
    /// kept (updated) instead of deleted on accept. Use this only
    /// when the branch must survive the request — the case the
    /// packaging guide names is a forward from a devel project (a
    /// Factory forward), where the source is a package that must keep
    /// existing. From a `home:` subproject the default stays:
    /// pr-guard refuses the SR without cleanup, and without it
    /// accepted branches pile up as leftovers. This selects the
    /// `update` value, not `noupdate`: the source is still updated
    /// to the accepted state, it is just not deleted. The value
    /// renders as no `<options>` element — except from the filer's
    /// branch project for the target, where the explicit `update`
    /// is kept instead: the server backfills `cleanup` for an
    /// omitted value there. See [`SourceUpdate::Update`] for the
    /// full rule. A non-home source must use this: cleanup from
    /// one is refused.
    pub fn without_cleanup(mut self) -> Self {
        self.source_update = SourceUpdate::Update;
        self
    }

    /// The owner of the source project, when it is a branch project
    /// for this payload's target (`home:<user>:branches:<target>`),
    /// and `None` otherwise. The match is exact: the segment after
    /// `:branches:` must equal the target project, so a branch of
    /// another project — or a `home:<user>` project that merely
    /// contains the word `branches` — is not one.
    fn branch_owner_for_target(&self) -> Option<&str> {
        let rest = self.source_project.strip_prefix("home:")?;
        let (user, branched) = rest.split_once(":branches:")?;
        if !user.is_empty() && !user.contains(':') && branched == self.target_project {
            Some(user)
        } else {
            None
        }
    }

    /// True when this payload's `update` must render as an explicit
    /// `<sourceupdate>update</sourceupdate>`: the source is a branch
    /// project for the target, and the filer is its owner — or the
    /// filer is unknown (`None`), in which case the rendering fails
    /// closed toward keeping the branch, since the source may be
    /// the filer's own. A branch project owned by someone else is
    /// not the filer's: the server backfills `cleanup` only for the
    /// filer's own branch project, so the omission is safe there
    /// and avoids the #738 403.
    fn is_filer_branch_source(&self, filer_login: Option<&str>) -> bool {
        match self.branch_owner_for_target() {
            None => false,
            Some(owner) => filer_login.is_none_or(|login| login == owner),
        }
    }

    /// Render the OBS request XML for this payload. All text is
    /// XML-escaped, so a description containing `&` or `<` cannot break
    /// out of its element. The action carries
    /// `<options><sourceupdate>…</sourceupdate></options>` with the
    /// payload's source-update value — except `update` from a source
    /// that is not the filer's branch project for the target, which
    /// renders no `<options>` element at all. See
    /// [`SrPayload::to_xml_for_filer`] for the rule.
    ///
    /// Crate-internal: the rendering is used by [`SrFiling`] (the
    /// dry-run note) and by the unit tests. Consumers never see XML;
    /// they file the typed payload through [`SrFiling::file`].
    /// The no-argument form renders with no filer login known; the
    /// filing path renders with the authenticated user — see
    /// [`SrPayload::to_xml_for_filer`].
    pub(crate) fn to_xml(&self) -> String {
        self.to_xml_for_filer(None)
    }

    /// Render the OBS request XML for this payload for `filer_login`,
    /// the authenticated OBS user filing it (`None` when the login
    /// is not known — the credential carries no username, as with
    /// an API token). The login decides the `update` rendering only:
    /// `cleanup` and `noupdate` always render explicitly, and
    /// `update` renders no `<options>` element except when the
    /// source is the filer's branch project for the target
    /// (`home:<login>:branches:<target>`), where the explicit
    /// `<sourceupdate>update</sourceupdate>` is kept. The server
    /// backfills `cleanup` for an omitted value from such a source
    /// (`BsRequestAction#cleanup_sourceupdate`, run on create
    /// whenever `global_write_through` is set — the production
    /// default), which would delete the branch on accept; the
    /// explicit value blocks the backfill, and it is safe there
    /// because the filer maintains their own branch. From any
    /// other source the omission is safe — the server stores no
    /// value and keeps the source — and it is what avoids the
    /// #738 403 for a filer who does not maintain the source
    /// package. With no login known the rendering fails closed
    /// toward keeping the branch: a branch-project source renders
    /// the explicit value, since it may be the filer's own. The
    /// live filing path always knows the login — it fails closed
    /// without a username before anything is filed — so the
    /// unknown-login rendering never reaches the server for a
    /// submit; it only validates and plans.
    pub(crate) fn to_xml_for_filer(&self, filer_login: Option<&str>) -> String {
        // `Update` renders no `<options>` element, except from the
        // filer's branch project for the target, where the explicit
        // value blocks the server's cleanup backfill (#738).
        let options = match self.source_update {
            SourceUpdate::Update if !self.is_filer_branch_source(filer_login) => String::new(),
            other => format!(
                "    <options><sourceupdate>{}</sourceupdate></options>\n",
                other.as_str()
            ),
        };
        format!(
            "<request>\n  <action type=\"submit\">\n    <source project=\"{}\" package=\"{}\" />\n    <target project=\"{}\" package=\"{}\" />\n{options}  </action>\n  <description>{}</description>\n</request>",
            xml_escape(&self.source_project),
            xml_escape(&self.source_package),
            xml_escape(&self.target_project),
            xml_escape(&self.target_package),
            xml_escape(self.description.as_str()),
        )
    }

    /// Verify the rendered XML is well-formed: tags are balanced and
    /// properly nested, there is exactly one root element (`request`),
    /// and the required elements are present in the expected nesting
    /// (`request > action[type=submit] > source, target` and
    /// `request > description`). A `<sourceupdate>`, when the action
    /// carries one, is also checked against the values the server
    /// accepts. This is a structural check on the generated XML, not
    /// a re-derivation of the payload.
    ///
    /// This validates the no-login rendering ([`SrPayload::to_xml`]):
    /// the filed rendering comes from [`SrPayload::to_xml_for_filer`]
    /// with the authenticated login, and the two differ only in
    /// whether `<options>` is present when the source is another
    /// user's branch project — both shapes are structurally valid,
    /// so the no-login shape covers the filed one.
    pub fn validate_xml(&self) -> Result<(), GeectlError> {
        validate_sr_xml(&self.to_xml())
    }
}

/// Verify rendered SR XML: well-formed, with the required
/// structure, an `<action>` carrying `type="submit"`, and at most
/// one `<sourceupdate>` in the action block, with a value the server
/// accepts when one is present. The action-type check exists so a
/// future edit to `to_xml` that changes the action type fails here,
/// at payload build time, instead of at the API.
fn validate_sr_xml(xml: &str) -> Result<(), GeectlError> {
    check_well_formed(xml, SUBMIT_REQUIRED_PATHS)?;
    // The rendered XML carries at most one <sourceupdate> in the
    // action block, with a value the server accepts — or none at
    // all (see [`SrPayload::to_xml_for_filer`]). The value comes
    // from the `SourceUpdate` enum, so it is always one of the
    // three — this check exists so a future edit to `to_xml` that
    // drops or mangles the attribute fails here, at payload build
    // time, instead of at the API.
    // A duplicated element reads as absent from
    // `sourceupdate_value`, so it is refused here first. The count
    // is scoped to the action block: a description literally
    // containing `<sourceupdate>` must not read as a second
    // element.
    if action_block(xml).matches("<sourceupdate>").count() > 1 {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "malformed SR XML: duplicated <sourceupdate> in <action>",
        ));
    }
    match sourceupdate_value(xml) {
        Some(value) if ["update", "noupdate", "cleanup"].contains(&value) => {}
        Some(value) => {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("malformed SR XML: unknown <sourceupdate> value {value:?}"),
            ));
        }
        // None is a missing <sourceupdate> in the action block:
        // what `to_xml` renders for `Update` from a source that is
        // not the filer's branch project for the target.
        None => {}
    }
    if request_block_matches_action(xml, "submit", ActionShape::Any) != Some(true) {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "malformed SR XML: <action> is not type=\"submit\"",
        ));
    }
    Ok(())
}

/// The `<action>…</action>` block of rendered SR XML, or the whole
/// document when it carries no action block (hand-built test XML).
/// The `<sourceupdate>` checks scope to this block: the description
/// follows the action, and one literally containing the element
/// text must not read as a second sourceupdate.
fn action_block(xml: &str) -> &str {
    let Some(start) = xml.find("<action") else {
        return xml;
    };
    let Some(end) = xml.find("</action>") else {
        return xml;
    };
    let end = end + "</action>".len();
    if end <= start {
        return xml;
    }
    &xml[start..end]
}

/// The `<sourceupdate>` value the rendered XML carries in its action
/// block, if exactly one `<sourceupdate>…</sourceupdate>` element is
/// present there. Any other shape (none, or more than one) reads as
/// absent: none is what `to_xml` renders for `Update` from a source
/// that is not the filer's branch project for the target, while more
/// than one is refused by the caller rather than guessed at. Text
/// outside the action block — a description literally containing
/// the element — is ignored.
fn sourceupdate_value(xml: &str) -> Option<&str> {
    let xml = action_block(xml);
    let open = "<sourceupdate>";
    let close = "</sourceupdate>";
    let start = xml.find(open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(close)?;
    let value = &rest[..end];
    // Exactly one element: a second opening or closing tag anywhere
    // in the action block means the document carries two values,
    // not one.
    if xml.matches(open).count() != 1 || xml.matches(close).count() != 1 {
        return None;
    }
    Some(value)
}

/// The validated maintenance-incident payload: which packages from
/// which project go into which maintenance project, and what the
/// incident says.
///
/// One action per source package: a single request carries the whole
/// incident, so the packages land together. The target is the
/// maintenance project itself (`openSUSE:Maintenance`, or the
/// incident project for a follow-up); the target package is never
/// specified — the server forbids it (`IllegalRequest`); the incident
/// package is named at accept time, when the server merges the source
/// into the incident project. The optional release project is the maintained product
/// the update releases into; the server resolves it to its update
/// instance and requires `maintenance_release` kind.
///
/// No source-update by default: unlike a submit request from a
/// home source, whose branch is a throwaway by default, the incident source is the
/// maintenance working area, which the maintainer may reuse for the
/// next incident. Opt in with [`MaintenanceIncidentPayload::with_cleanup`]
/// when the branch must die on accept.
///
/// A project-level incident (no packages at all) is legal on the
/// server but out of scope here: the skill files incidents per
/// package, and the dedup check keys on the source package. The
/// fields are private: a payload can only be built through
/// [`MaintenanceIncidentPayload::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintenanceIncidentPayload {
    /// The project the update comes from (the maintenance branch).
    source_project: String,
    /// The packages in the source project, one action each.
    source_packages: Vec<String>,
    /// The maintenance project the incident targets.
    target_project: String,
    /// The maintained product the update releases into, if any.
    target_releaseproject: Option<String>,
    /// What OBS does with the source branch when the incident is
    /// accepted. None renders no `<options>` at all.
    source_update: Option<SourceUpdate>,
    /// The incident description text.
    description: String,
}

impl MaintenanceIncidentPayload {
    /// Build and validate a payload. Every name must be a valid OBS
    /// project/package name, at least one source package is required,
    /// with no duplicates, and the description must be non-empty.
    /// Returns Err instead of
    /// building a payload that could not be filed.
    pub fn new(
        source_project: &str,
        source_packages: &[&str],
        target_project: &str,
        description: &str,
    ) -> Result<Self, GeectlError> {
        let payload = MaintenanceIncidentPayload {
            source_project: source_project.to_string(),
            source_packages: source_packages.iter().map(|p| p.to_string()).collect(),
            target_project: target_project.to_string(),
            target_releaseproject: None,
            source_update: None,
            description: description.to_string(),
        };
        payload.validate_semantics()?;
        payload.validate_xml()?;
        Ok(payload)
    }

    /// Set the release project the update releases into. The name
    /// must be a valid OBS project name; the server resolves it to
    /// its update instance at filing time, requires
    /// `maintenance_release` kind, and stores the resolved name. The
    /// dedup keys on the release project as filed, so a release
    /// project that resolves elsewhere may slip past a later dedup;
    /// a `maintenance_release` project resolves to itself, so the
    /// normal case is unaffected.
    pub fn with_release_project(mut self, release_project: &str) -> Result<Self, GeectlError> {
        if !valid_obs_name(release_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name for release project: {release_project:?}"),
            ));
        }
        self.target_releaseproject = Some(release_project.to_string());
        self.validate_xml()?;
        Ok(self)
    }

    /// Opt in to branch cleanup: the source branch is deleted when
    /// the incident is accepted. Use this only when the branch is a
    /// throwaway; by default the branch survives the incident. Home
    /// projects only: the opt-in is refused for any other source
    /// project, by the same rule as a submit payload.
    pub fn with_cleanup(mut self) -> Result<Self, GeectlError> {
        self.source_update = Some(SourceUpdate::Cleanup);
        self.check_cleanup_scope()?;
        self.validate_xml()?;
        Ok(self)
    }

    /// The project the update comes from.
    pub fn source_project(&self) -> &str {
        &self.source_project
    }

    /// The packages in the source project, one action each.
    pub fn source_packages(&self) -> &[String] {
        &self.source_packages
    }

    /// The maintenance project the incident targets.
    pub fn target_project(&self) -> &str {
        &self.target_project
    }

    /// The maintained product the update releases into, if any.
    pub fn target_releaseproject(&self) -> Option<&str> {
        self.target_releaseproject.as_deref()
    }

    /// What OBS does with the source branch on accept, if any.
    pub fn source_update(&self) -> Option<SourceUpdate> {
        self.source_update
    }

    /// The incident description text.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// The semantic checks [`MaintenanceIncidentPayload::new`] runs:
    /// every name must be a valid OBS project/package name, at least
    /// one source package is required, with no duplicates, and the
    /// description must be non-empty.
    /// [`SrFiling::file_maintenance_incident`] runs the
    /// same checks again on the filing path.
    pub fn validate_semantics(&self) -> Result<(), GeectlError> {
        if !valid_obs_name(&self.source_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "invalid OBS project name for source project: {:?}",
                    self.source_project
                ),
            ));
        }
        if self.source_packages.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a maintenance incident needs at least one source package",
            ));
        }
        // One action per source package: a duplicate would render two
        // identical actions, which the server refuses
        // (`ConflictingActions` on the incident `uniq_key`).
        let mut seen: Vec<&String> = Vec::new();
        for package in &self.source_packages {
            if !valid_obs_name(package) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS package name for source package: {package:?}"),
                ));
            }
            if seen.contains(&package) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("a maintenance incident lists source package {package:?} twice"),
                ));
            }
            seen.push(package);
        }
        if !valid_obs_name(&self.target_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "invalid OBS project name for target project: {:?}",
                    self.target_project
                ),
            ));
        }
        if let Some(release_project) = &self.target_releaseproject {
            if !valid_obs_name(release_project) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS project name for release project: {release_project:?}"),
                ));
            }
        }
        if self.description.trim().is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "maintenance incident description must not be empty",
            ));
        }
        Ok(())
    }

    /// Refuse a cleanup value on a non-home source: the opt-in
    /// deletes the source branch on accept and applies to home
    /// projects only, by the same rule as a submit payload (see
    /// [`SrPayload::check_cleanup_scope`]). This runs on the filing
    /// path and at the opt-in itself, so a non-home source is
    /// refused the moment it opts in, and a payload that reaches
    /// filing is re-checked there too.
    pub fn check_cleanup_scope(&self) -> Result<(), GeectlError> {
        if self.source_update == Some(SourceUpdate::Cleanup)
            && !is_home_project(&self.source_project)
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "cannot file a maintenance incident with cleanup from {}: cleanup deletes the source branch on accept and applies to home projects only; omit --with-cleanup to keep the source",
                    self.source_project
                ),
            ));
        }
        Ok(())
    }

    /// Render the OBS request XML for this payload: one
    /// `maintenance_incident` action per source package, each with
    /// its source and the shared target (plus the release project,
    /// when set), and an `<options>` block only when cleanup is
    /// opted in. All text is XML-escaped.
    pub fn to_xml(&self) -> String {
        let mut actions = String::new();
        for package in &self.source_packages {
            actions.push_str("  <action type=\"maintenance_incident\">\n");
            actions.push_str(&format!(
                "    <source project=\"{}\" package=\"{}\" />\n",
                xml_escape(&self.source_project),
                xml_escape(package),
            ));
            actions.push_str(&format!(
                "    <target project=\"{}\"{} />\n",
                xml_escape(&self.target_project),
                match &self.target_releaseproject {
                    Some(release_project) =>
                        format!(" releaseproject=\"{}\"", xml_escape(release_project)),
                    None => String::new(),
                },
            ));
            if let Some(source_update) = self.source_update {
                actions.push_str(&format!(
                    "    <options><sourceupdate>{}</sourceupdate></options>\n",
                    source_update.as_str(),
                ));
            }
            actions.push_str("  </action>\n");
        }
        format!(
            "<request>\n{actions}  <description>{}</description>\n</request>",
            xml_escape(&self.description),
        )
    }

    /// Verify the rendered XML is well-formed and carries exactly
    /// one `maintenance_incident` action per source package, each
    /// with its source and target, plus the description — and a
    /// `<sourceupdate>` in every action exactly when cleanup is
    /// opted in, with a value the server accepts.
    pub fn validate_xml(&self) -> Result<(), GeectlError> {
        let xml = self.to_xml();
        check_well_formed(
            &xml,
            &[
                "request/action",
                "request/action/source",
                "request/action/target",
                "request/description",
            ],
        )?;
        let types = action_types(&xml)?;
        if types.len() != self.source_packages.len()
            || types.iter().any(|t| t != "maintenance_incident")
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "malformed maintenance incident XML: expected {} maintenance_incident action(s), found {} action(s) of type(s) {types:?}",
                    self.source_packages.len(),
                    types.len(),
                ),
            ));
        }
        let expected = if self.source_update.is_some() {
            self.source_packages.len()
        } else {
            0
        };
        if xml.matches("<sourceupdate>cleanup</sourceupdate>").count() != expected
            || xml.matches("<sourceupdate>").count() != expected
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "malformed maintenance incident XML: <sourceupdate> does not match the opted-in cleanup",
            ));
        }
        Ok(())
    }
}

/// The validated maintenance-release payload: which packages from
/// which incident project go into which release (update) project,
/// and what the release says.
///
/// One action per source package: a single request carries the whole
/// release, so the packages land together. The target is the release
/// project itself; the target package is the plain package name — the
/// incident package names `<package>.<release-project>` (with `:` as
/// `_`), and the release lands it under the plain name, so each
/// target package is derived from its source package by stripping
/// that suffix, unless the caller names it explicitly. There is no
/// package-less form here: a source package without the suffix, and
/// no explicit target, refuses at construction with the override
/// named. (`missing_patchinfo` is not about the target naming: the
/// server refuses a release whose incident carries no patchinfo
/// package — a release that would release no binaries.)
///
/// No source-update: the release carries no `<options>` — the
/// incident project is the maintenance record, not a throwaway
/// branch. The fields are private: a payload can only be built
/// through [`MaintenanceReleasePayload::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintenanceReleasePayload {
    /// The incident project the release comes from.
    source_project: String,
    /// The packages in the incident project, one action each.
    source_packages: Vec<String>,
    /// The release (update) project the release targets.
    target_project: String,
    /// The package in the target project, one per source package,
    /// in source order.
    target_packages: Vec<String>,
    /// The release description text.
    description: String,
}

impl MaintenanceReleasePayload {
    /// Build and validate a payload. Every name must be a valid OBS
    /// project/package name, at least one source package is required,
    /// with no duplicates, and the description must be non-empty.
    /// `target_packages` names the target package per source package,
    /// in order; pass an empty slice to derive each one from its
    /// source package by stripping the incident suffix
    /// (`.<target-project>` with `:` as `_`). A non-empty slice must
    /// name one target per source package. Returns Err instead of
    /// building a payload that could not be filed.
    pub fn new(
        source_project: &str,
        source_packages: &[&str],
        target_project: &str,
        target_packages: &[&str],
        description: &str,
    ) -> Result<Self, GeectlError> {
        let resolved =
            Self::resolve_target_packages(source_packages, target_project, target_packages)?;
        let payload = MaintenanceReleasePayload {
            source_project: source_project.to_string(),
            source_packages: source_packages.iter().map(|p| p.to_string()).collect(),
            target_project: target_project.to_string(),
            target_packages: resolved,
            description: description.to_string(),
        };
        payload.validate_semantics()?;
        payload.validate_xml()?;
        Ok(payload)
    }

    /// Resolve the target package per source package: the explicit
    /// names when given, else the derived plain name. A non-empty
    /// explicit list must name one target per source package.
    fn resolve_target_packages(
        source_packages: &[&str],
        target_project: &str,
        target_packages: &[&str],
    ) -> Result<Vec<String>, GeectlError> {
        if target_packages.is_empty() {
            return source_packages
                .iter()
                .map(|package| Self::derive_target_package(package, target_project))
                .collect();
        }
        if target_packages.len() != source_packages.len() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "a maintenance release names {} target package(s) for {} source package(s): one target per source, in order",
                    target_packages.len(),
                    source_packages.len(),
                ),
            ));
        }
        Ok(target_packages.iter().map(|p| p.to_string()).collect())
    }

    /// Derive one target package from its source package: strip the
    /// incident suffix — `.` plus the target project with `:` as `_`.
    /// The accept of the incident names the incident package
    /// `<package>.<release-project>`, so the suffix is the release
    /// project; a source package without it is not an incident
    /// package, and the error names the override.
    fn derive_target_package(
        source_package: &str,
        target_project: &str,
    ) -> Result<String, GeectlError> {
        let suffix = format!(".{}", target_project.replace(':', "_"));
        match source_package.strip_suffix(&suffix) {
            Some(plain) if !plain.is_empty() => Ok(plain.to_string()),
            _ => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "source package {source_package:?} carries no incident suffix {suffix:?} for release into {target_project}: pass --target-package for the plain package name",
                ),
            )),
        }
    }

    /// The incident project the release comes from.
    pub fn source_project(&self) -> &str {
        &self.source_project
    }

    /// The packages in the incident project, one action each.
    pub fn source_packages(&self) -> &[String] {
        &self.source_packages
    }

    /// The release (update) project the release targets.
    pub fn target_project(&self) -> &str {
        &self.target_project
    }

    /// The package in the target project, one per source package,
    /// in source order.
    pub fn target_packages(&self) -> &[String] {
        &self.target_packages
    }

    /// The release description text.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// The semantic checks [`MaintenanceReleasePayload::new`] runs:
    /// every name must be a valid OBS project/package name, at least
    /// one source package is required, with no duplicates, the target
    /// packages match the sources one-to-one with no duplicates, and
    /// the description must be non-empty.
    /// [`SrFiling::file_maintenance_release`] runs the
    /// same checks again on the filing path.
    pub fn validate_semantics(&self) -> Result<(), GeectlError> {
        if !valid_obs_name(&self.source_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "invalid OBS project name for source project: {:?}",
                    self.source_project
                ),
            ));
        }
        if self.source_packages.is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "a maintenance release needs at least one source package",
            ));
        }
        // One action per source package: a duplicate would render two
        // identical actions, which the server refuses
        // (`ConflictingActions` on the release `uniq_key`).
        let mut seen: Vec<&String> = Vec::new();
        for package in &self.source_packages {
            if !valid_obs_name(package) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS package name for source package: {package:?}"),
                ));
            }
            if seen.contains(&package) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("a maintenance release lists source package {package:?} twice"),
                ));
            }
            seen.push(package);
        }
        if !valid_obs_name(&self.target_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "invalid OBS project name for target project: {:?}",
                    self.target_project
                ),
            ));
        }
        // One target per source, in order, with no duplicates: two
        // actions landing under the same target package would collide
        // on accept.
        if self.target_packages.len() != self.source_packages.len() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "a maintenance release names {} target package(s) for {} source package(s): one target per source, in order",
                    self.target_packages.len(),
                    self.source_packages.len(),
                ),
            ));
        }
        let mut seen_targets: Vec<&String> = Vec::new();
        for package in &self.target_packages {
            if !valid_obs_name(package) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS package name for target package: {package:?}"),
                ));
            }
            if seen_targets.contains(&package) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("a maintenance release lists target package {package:?} twice"),
                ));
            }
            seen_targets.push(package);
        }
        if self.description.trim().is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "maintenance release description must not be empty",
            ));
        }
        Ok(())
    }

    /// Render the OBS request XML for this payload: one
    /// `maintenance_release` action per source package, each with
    /// its source and the shared target plus the target package, and
    /// no `<options>` — the release carries none. All text is
    /// XML-escaped.
    pub fn to_xml(&self) -> String {
        let mut actions = String::new();
        for (package, target_package) in
            self.source_packages.iter().zip(self.target_packages.iter())
        {
            actions.push_str("  <action type=\"maintenance_release\">\n");
            actions.push_str(&format!(
                "    <source project=\"{}\" package=\"{}\" />\n",
                xml_escape(&self.source_project),
                xml_escape(package),
            ));
            actions.push_str(&format!(
                "    <target project=\"{}\" package=\"{}\" />\n",
                xml_escape(&self.target_project),
                xml_escape(target_package),
            ));
            actions.push_str("  </action>\n");
        }
        format!(
            "<request>\n{actions}  <description>{}</description>\n</request>",
            xml_escape(&self.description),
        )
    }

    /// Verify the rendered XML is well-formed and carries exactly
    /// one `maintenance_release` action per source package, each
    /// with its source and target, plus the description.
    pub fn validate_xml(&self) -> Result<(), GeectlError> {
        let xml = self.to_xml();
        check_well_formed(
            &xml,
            &[
                "request/action",
                "request/action/source",
                "request/action/target",
                "request/description",
            ],
        )?;
        let types = action_types(&xml)?;
        if types.len() != self.source_packages.len()
            || types.iter().any(|t| t != "maintenance_release")
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "malformed maintenance release XML: expected {} maintenance_release action(s), found {} action(s) of type(s) {types:?}",
                    self.source_packages.len(),
                    types.len(),
                ),
            ));
        }
        Ok(())
    }
}

/// The validated release payload: which project (and packages) a
/// plain `release` action releases, and the description. The target
/// is resolved by the server from the source project's release
/// targets (`trigger="manual"`), so the payload names no target:
/// osc's `releaserequest` files the same source-only shape, and the
/// server materializes the target (project, package, repository)
/// into the action on create. An empty package list releases the
/// whole project: the server expands it into one action per package
/// in the source project. No source-update: the release carries no
/// `<options>` — the release transfers the sources and binaries as
/// built. The fields are private: a payload can only be built
/// through [`ReleasePayload::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasePayload {
    /// The project the release comes from.
    source_project: String,
    /// The packages in the source project, one action each; empty
    /// releases the whole project.
    source_packages: Vec<String>,
    /// The release description text.
    description: String,
}

impl ReleasePayload {
    /// Build and validate a payload. Every name must be a valid OBS
    /// project/package name, with no duplicates, and the description
    /// must be non-empty. An empty package list releases the whole
    /// project. Returns Err instead of building a payload that could
    /// not be filed.
    pub fn new(
        source_project: &str,
        source_packages: &[&str],
        description: &str,
    ) -> Result<Self, GeectlError> {
        let payload = ReleasePayload {
            source_project: source_project.to_string(),
            source_packages: source_packages.iter().map(|p| p.to_string()).collect(),
            description: description.to_string(),
        };
        payload.validate_semantics()?;
        payload.validate_xml()?;
        Ok(payload)
    }

    /// The project the release comes from.
    pub fn source_project(&self) -> &str {
        &self.source_project
    }

    /// The packages in the source project, one action each; empty
    /// releases the whole project.
    pub fn source_packages(&self) -> &[String] {
        &self.source_packages
    }

    /// The release description text.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// The semantic checks [`ReleasePayload::new`] runs: every name
    /// must be a valid OBS project/package name, with no duplicates,
    /// and the description must be non-empty.
    /// [`SrFiling::file_release`] runs the same checks again on the
    /// filing path.
    pub fn validate_semantics(&self) -> Result<(), GeectlError> {
        if !valid_obs_name(&self.source_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "invalid OBS project name for source project: {:?}",
                    self.source_project
                ),
            ));
        }
        let mut seen: Vec<&String> = Vec::new();
        for package in &self.source_packages {
            if !valid_obs_name(package) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS package name for source package: {package:?}"),
                ));
            }
            if seen.contains(&package) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("a release lists source package {package:?} twice"),
                ));
            }
            seen.push(package);
        }
        if self.description.trim().is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "release description must not be empty",
            ));
        }
        Ok(())
    }

    /// Render the OBS request XML for this payload: one `release`
    /// action per source package, each with its source only — the
    /// server resolves the release target from the source project's
    /// release targets — or a single project-level action when no
    /// package is named, plus the description. All text is
    /// XML-escaped.
    pub fn to_xml(&self) -> String {
        let mut actions = String::new();
        if self.source_packages.is_empty() {
            actions.push_str("  <action type=\"release\">\n");
            actions.push_str(&format!(
                "    <source project=\"{}\" />\n",
                xml_escape(&self.source_project),
            ));
            actions.push_str("  </action>\n");
        } else {
            for package in &self.source_packages {
                actions.push_str("  <action type=\"release\">\n");
                actions.push_str(&format!(
                    "    <source project=\"{}\" package=\"{}\" />\n",
                    xml_escape(&self.source_project),
                    xml_escape(package),
                ));
                actions.push_str("  </action>\n");
            }
        }
        format!(
            "<request>\n{actions}  <description>{}</description>\n</request>",
            xml_escape(&self.description),
        )
    }

    /// Verify the rendered XML is well-formed and carries exactly
    /// one `release` action per source package — or one
    /// project-level action when no package is named — plus the
    /// description.
    pub fn validate_xml(&self) -> Result<(), GeectlError> {
        let xml = self.to_xml();
        check_well_formed(
            &xml,
            &[
                "request/action",
                "request/action/source",
                "request/description",
            ],
        )?;
        let types = action_types(&xml)?;
        let expected = self.source_packages.len().max(1);
        if types.len() != expected || types.iter().any(|t| t != "release") {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "malformed release XML: expected {expected} release action(s), found {} action(s) of type(s) {types:?}",
                    types.len(),
                ),
            ));
        }
        Ok(())
    }
}

/// The validated change-devel payload: which package's devel
/// project changes, and to what.
///
/// The source is the NEW devel (project + package); the target is
/// the package whose devel definition changes. On accept the server
/// points the target package's devel at the source. No options are
/// ever sent: the server forbids `sourceupdate`, `source_rev`,
/// `target_releaseproject`, and `target_repository` on this action
/// type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeDevelPayload {
    /// The project holding the new devel package.
    source_project: String,
    /// The new devel package.
    source_package: String,
    /// The project holding the package whose devel changes.
    target_project: String,
    /// The package whose devel changes.
    target_package: String,
    /// The request description text.
    description: String,
}

impl ChangeDevelPayload {
    /// Build and validate a payload. Every name must be a valid OBS
    /// project/package name and the description must be non-empty.
    pub fn new(
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
        description: &str,
    ) -> Result<Self, GeectlError> {
        let payload = ChangeDevelPayload {
            source_project: source_project.to_string(),
            source_package: source_package.to_string(),
            target_project: target_project.to_string(),
            target_package: target_package.to_string(),
            description: description.to_string(),
        };
        payload.validate_semantics()?;
        payload.validate_xml()?;
        Ok(payload)
    }

    /// The project holding the new devel package.
    pub fn source_project(&self) -> &str {
        &self.source_project
    }

    /// The new devel package.
    pub fn source_package(&self) -> &str {
        &self.source_package
    }

    /// The project holding the package whose devel changes.
    pub fn target_project(&self) -> &str {
        &self.target_project
    }

    /// The package whose devel changes.
    pub fn target_package(&self) -> &str {
        &self.target_package
    }

    /// The request description text.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// The semantic checks [`ChangeDevelPayload::new`] runs: every
    /// name must be a valid OBS project/package name and the
    /// description must be non-empty.
    pub fn validate_semantics(&self) -> Result<(), GeectlError> {
        for (label, value) in [
            ("source project", self.source_project.as_str()),
            ("target project", self.target_project.as_str()),
        ] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS project name for {label}: {value:?}"),
                ));
            }
        }
        for (label, value) in [
            ("source package", self.source_package.as_str()),
            ("target package", self.target_package.as_str()),
        ] {
            if !valid_obs_name(value) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS package name for {label}: {value:?}"),
                ));
            }
        }
        if self.description.trim().is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "change-devel description must not be empty",
            ));
        }
        Ok(())
    }

    /// Render the OBS request XML for this payload: one
    /// `change_devel` action with its source and target. All text
    /// is XML-escaped. No `<options>`: the server forbids them here.
    pub fn to_xml(&self) -> String {
        format!(
            "<request>\n  <action type=\"change_devel\">\n    <source project=\"{}\" package=\"{}\" />\n    <target project=\"{}\" package=\"{}\" />\n  </action>\n  <description>{}</description>\n</request>",
            xml_escape(&self.source_project),
            xml_escape(&self.source_package),
            xml_escape(&self.target_project),
            xml_escape(&self.target_package),
            xml_escape(&self.description),
        )
    }

    /// Verify the rendered XML is well-formed and carries exactly
    /// one `change_devel` action with its source and target, plus
    /// the description — and no `<options>` block.
    pub fn validate_xml(&self) -> Result<(), GeectlError> {
        let xml = self.to_xml();
        check_well_formed(
            &xml,
            &[
                "request/action",
                "request/action/source",
                "request/action/target",
                "request/description",
            ],
        )?;
        if action_types(&xml)? != ["change_devel"] {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "malformed change-devel XML: expected exactly one change_devel action",
            ));
        }
        if xml.contains("<options>") {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "malformed change-devel XML: <options> is forbidden on this action type",
            ));
        }
        Ok(())
    }
}

/// Grant a person or a group a role on a project or a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddRolePayload {
    /// The project the role is granted on.
    target_project: String,
    /// The package the role is granted on; absent for a
    /// project-level grant.
    target_package: Option<String>,
    /// The person and the role granted, when the action names one.
    person: Option<(String, String)>,
    /// The group and the role granted, when the action names one.
    group: Option<(String, String)>,
    /// The request description text.
    description: String,
}

impl AddRolePayload {
    /// Build and validate a payload. The target project (and package,
    /// when named) must be valid OBS names, at least one of person
    /// and group must be named, a person and a group named together
    /// must carry the same role (the server keeps one role per
    /// action), and the description must be non-empty.
    pub fn new(
        target_project: &str,
        target_package: Option<&str>,
        person: Option<(&str, &str)>,
        group: Option<(&str, &str)>,
        description: &str,
    ) -> Result<Self, GeectlError> {
        let payload = AddRolePayload {
            target_project: target_project.to_string(),
            target_package: target_package.map(str::to_string),
            person: person.map(|(name, role)| (name.to_string(), role.to_string())),
            group: group.map(|(name, role)| (name.to_string(), role.to_string())),
            description: description.to_string(),
        };
        payload.validate_semantics()?;
        payload.validate_xml()?;
        Ok(payload)
    }

    /// The project the role is granted on.
    pub fn target_project(&self) -> &str {
        &self.target_project
    }

    /// The package the role is granted on; None for a project-level
    /// grant.
    pub fn target_package(&self) -> Option<&str> {
        self.target_package.as_deref()
    }

    /// The person and the role granted, when the action names one.
    pub fn person(&self) -> Option<(&str, &str)> {
        self.person
            .as_ref()
            .map(|(name, role)| (name.as_str(), role.as_str()))
    }

    /// The group and the role granted, when the action names one.
    pub fn group(&self) -> Option<(&str, &str)> {
        self.group
            .as_ref()
            .map(|(name, role)| (name.as_str(), role.as_str()))
    }

    /// The request description text.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// The semantic checks [`AddRolePayload::new`] runs: the target
    /// project (and package, when named) must be valid OBS names,
    /// every named person or group must be a valid OBS name with a
    /// non-empty role, at least one of person and group must be
    /// named, a person and a group named together must carry the
    /// same role, and the description must be non-empty.
    pub fn validate_semantics(&self) -> Result<(), GeectlError> {
        if !valid_obs_name(&self.target_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "invalid OBS project name for target project: {:?}",
                    self.target_project
                ),
            ));
        }
        if let Some(package) = &self.target_package {
            if !valid_obs_name(package) {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!("invalid OBS package name for target package: {package:?}"),
                ));
            }
        }
        for (label, grantee) in [("person", &self.person), ("group", &self.group)] {
            if let Some((name, role)) = grantee {
                if !valid_obs_name(name) {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("invalid OBS name for {label}: {name:?}"),
                    ));
                }
                if role.is_empty() {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("role must not be empty for {label} {name:?}"),
                    ));
                }
            }
        }
        if let (Some((_, person_role)), Some((_, group_role))) = (&self.person, &self.group) {
            if person_role != group_role {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "add-role payload grants different roles to person ({person_role:?}) and group ({group_role:?}); the server keeps one role per action"
                    ),
                ));
            }
        }
        if self.person.is_none() && self.group.is_none() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "add-role payload must name a person or a group",
            ));
        }
        if self.description.trim().is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "add-role description must not be empty",
            ));
        }
        Ok(())
    }

    /// Render the OBS request XML for this payload: one `add_role`
    /// action with its target and the person and/or group granted.
    /// All text is XML-escaped. No `<options>`: the server forbids
    /// them here.
    pub fn to_xml(&self) -> String {
        let mut out = String::from("<request>\n  <action type=\"add_role\">\n");
        out.push_str(&format!(
            "    <target project=\"{}\"",
            xml_escape(&self.target_project)
        ));
        if let Some(package) = &self.target_package {
            out.push_str(&format!(" package=\"{}\"", xml_escape(package)));
        }
        out.push_str(" />\n");
        if let Some((name, role)) = &self.person {
            out.push_str(&format!(
                "    <person name=\"{}\" role=\"{}\" />\n",
                xml_escape(name),
                xml_escape(role)
            ));
        }
        if let Some((name, role)) = &self.group {
            out.push_str(&format!(
                "    <group name=\"{}\" role=\"{}\" />\n",
                xml_escape(name),
                xml_escape(role)
            ));
        }
        out.push_str("  </action>\n");
        out.push_str(&format!(
            "  <description>{}</description>\n</request>",
            xml_escape(&self.description),
        ));
        out
    }

    /// Verify the rendered XML is well-formed and carries exactly
    /// one `add_role` action with its target, plus the description —
    /// and no `<options>` block.
    pub fn validate_xml(&self) -> Result<(), GeectlError> {
        let xml = self.to_xml();
        check_well_formed(
            &xml,
            &[
                "request/action",
                "request/action/target",
                "request/description",
            ],
        )?;
        if action_types(&xml)? != ["add_role"] {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "malformed add-role XML: expected exactly one add_role action",
            ));
        }
        if xml.contains("<options>") {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "malformed add-role XML: <options> is forbidden on this action type",
            ));
        }
        Ok(())
    }
}

/// What a delete request targets: one package, one repository, or
/// the whole project. The server forbids a target package and a
/// target repository together, so the shape is an enum, not two
/// optional fields — the forbidden combination is unrepresentable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeleteTarget {
    /// Delete one package from the target project.
    Package(String),
    /// Delete one repository from the target project.
    Repository(String),
    /// Delete the whole target project.
    WholeProject,
}

/// One maintained instance of a package: a project carrying the
/// maintenance attribute, with the package it would branch from and
/// where the branch would land. From the dry-run branch report
/// (`POST /source?cmd=branch&dryrun=1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintainedInstance {
    /// The project the package is branched from.
    pub source_project: String,
    /// The package that would be branched.
    pub source_package: String,
    /// The devel project the branch copies newer sources from, when
    /// the package has a devel package.
    pub devel_project: Option<String>,
    /// The devel package the branch copies newer sources from.
    pub devel_package: Option<String>,
    /// The project the branch would land in.
    pub target_project: String,
    /// The package the branch would land as — the report's name with
    /// `:` → `_`, matching the live branch.
    pub target_package: String,
}

/// Options for branching a maintained package (`POST
/// /source?cmd=branch`). The attribute marks which projects maintain
/// the package; the update project attribute points each of them at
/// its update project; the target project overrides the
/// server-derived branch project.
#[derive(Debug, Clone)]
pub struct MaintenanceBranchOptions {
    pub(crate) attribute: String,
    pub(crate) update_project_attribute: String,
    pub(crate) target_project: Option<String>,
}

impl MaintenanceBranchOptions {
    /// Defaults: attribute `OBS:Maintained`, update project
    /// attribute `OBS:UpdateProject`, no target project override
    /// (the server derives
    /// `home:<user>:branches:OBS_Maintained:<package>` — the attribute
    /// with `:` → `_`).
    pub fn new() -> Self {
        MaintenanceBranchOptions {
            attribute: "OBS:Maintained".to_string(),
            update_project_attribute: "OBS:UpdateProject".to_string(),
            target_project: None,
        }
    }

    /// The attribute that marks a project as maintaining the package
    /// (`NAMESPACE:NAME`, e.g. `OBS:Maintained`).
    pub fn with_attribute(mut self, attribute: &str) -> Result<Self, GeectlError> {
        if !valid_attribute_name(attribute) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS attribute name: {attribute:?} (expected NAMESPACE:NAME)"),
            ));
        }
        self.attribute = attribute.to_string();
        Ok(self)
    }

    /// The attribute that points a project at its update project
    /// (`NAMESPACE:NAME`, e.g. `OBS:UpdateProject`). The server
    /// refuses a value that is not in that shape.
    pub fn with_update_project_attribute(mut self, attribute: &str) -> Result<Self, GeectlError> {
        if !valid_attribute_name(attribute) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS attribute name: {attribute:?} (expected NAMESPACE:NAME)"),
            ));
        }
        self.update_project_attribute = attribute.to_string();
        Ok(self)
    }

    /// Branch into this project instead of the server-derived one.
    pub fn with_target_project(mut self, target_project: &str) -> Result<Self, GeectlError> {
        if !valid_obs_name(target_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("invalid OBS project name for target project: {target_project:?}"),
            ));
        }
        self.target_project = Some(target_project.to_string());
        Ok(self)
    }
}

impl Default for MaintenanceBranchOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// Where a maintenance branch landed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintenanceBranchResult {
    /// The project the branch landed in.
    pub target_project: String,
    /// The package the branch landed as. None when several packages
    /// were branched: the server then reports only the project.
    pub target_package: Option<String>,
    /// The project the package was branched from (single-package
    /// branches only).
    pub source_project: Option<String>,
    /// The package that was branched (single-package branches only).
    pub source_package: Option<String>,
}

/// The created maintenance incident: the maintenance project it
/// was opened in and the incident project the server opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintenanceIncidentResult {
    /// The maintenance project the incident was opened in.
    pub project: String,
    /// The incident project the server opened
    /// (`openSUSE:Maintenance:<id>`).
    pub incident_project: String,
}

/// The validated delete-request payload: what gets deleted, and
/// what the request says.
///
/// The target project is always required; the target (package,
/// repository, or whole project) comes from [`DeleteTarget`]. On
/// accept the server deletes exactly that — a package, a repository,
/// or the project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletePayload {
    /// The project the deletion targets.
    target_project: String,
    /// What inside it gets deleted.
    target: DeleteTarget,
    /// The request description text.
    description: String,
    /// The auto-accept time, when set: the server accepts the
    /// request on its own once this UTC time passes (`osc
    /// deletereq --accept-in-hours`). `None` files a plain
    /// request that waits for a human.
    accept_at: Option<String>,
}

impl DeletePayload {
    /// Build and validate a payload. The target project and (for a
    /// package or repository target) the target name must be valid
    /// OBS names, and the description must be non-empty.
    pub fn new(
        target_project: &str,
        target: DeleteTarget,
        description: &str,
    ) -> Result<Self, GeectlError> {
        let payload = DeletePayload {
            target_project: target_project.to_string(),
            target,
            description: description.to_string(),
            accept_at: None,
        };
        payload.validate_semantics()?;
        payload.validate_xml()?;
        Ok(payload)
    }

    /// The project the deletion targets.
    pub fn target_project(&self) -> &str {
        &self.target_project
    }

    /// What inside it gets deleted.
    pub fn target(&self) -> &DeleteTarget {
        &self.target
    }

    /// The request description text.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// The auto-accept time, when one is set.
    pub fn accept_at(&self) -> Option<&str> {
        self.accept_at.as_deref()
    }

    /// Set the auto-accept time to `hours` from now (UTC), as `osc
    /// deletereq --accept-in-hours` does: the server accepts the
    /// request on its own once that time passes. The timestamp is
    /// computed now, in ISO-8601 UTC with a `+00:00` offset, and
    /// rendered after `<description>`, the order osc emits. Hours
    /// that overflow the clock or would land past year 9999 are
    /// refused — a four-digit year is the most the format carries.
    /// Zero hours is allowed, matching osc: the CLI passes
    /// `--accept-in-hours 0` through as a timer for now (the value
    /// arrives as the string `"0"`, which is truthy in Python), so
    /// the method and the CLI agree on 0.
    pub fn with_accept_at_in_hours(mut self, hours: u64) -> Result<Self, GeectlError> {
        self.accept_at = Some(accept_at_in_hours(hours)?);
        self.validate_xml()?;
        Ok(self)
    }

    /// The semantic checks [`DeletePayload::new`] runs: the target
    /// project and the target name (when there is one) must be valid
    /// OBS names, and the description must be non-empty.
    pub fn validate_semantics(&self) -> Result<(), GeectlError> {
        if !valid_obs_name(&self.target_project) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "invalid OBS project name for target project: {:?}",
                    self.target_project
                ),
            ));
        }
        match &self.target {
            DeleteTarget::Package(package) => {
                if !valid_obs_name(package) {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("invalid OBS package name for target package: {package:?}"),
                    ));
                }
            }
            DeleteTarget::Repository(repository) => {
                if !valid_obs_name(repository) {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "invalid OBS repository name for target repository: {repository:?}"
                        ),
                    ));
                }
            }
            DeleteTarget::WholeProject => {}
        }
        if self.description.trim().is_empty() {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "delete description must not be empty",
            ));
        }
        Ok(())
    }

    /// Render the OBS request XML for this payload: one `delete`
    /// action with its target (package, repository, or neither for
    /// a whole-project delete), then the description, then the
    /// auto-accept time when one is set. All text is XML-escaped.
    pub fn to_xml(&self) -> String {
        let target_attrs = match &self.target {
            DeleteTarget::Package(package) => {
                format!(" package=\"{}\"", xml_escape(package))
            }
            DeleteTarget::Repository(repository) => {
                format!(" repository=\"{}\"", xml_escape(repository))
            }
            DeleteTarget::WholeProject => String::new(),
        };
        let accept_at = match &self.accept_at {
            Some(accept_at) => format!("\n  <accept_at>{}</accept_at>", xml_escape(accept_at)),
            None => String::new(),
        };
        format!(
            "<request>\n  <action type=\"delete\">\n    <target project=\"{}\"{} />\n  </action>\n  <description>{}</description>{}\n</request>",
            xml_escape(&self.target_project),
            target_attrs,
            xml_escape(&self.description),
            accept_at,
        )
    }

    /// Verify the rendered XML is well-formed and carries exactly
    /// one `delete` action with its target, plus the description —
    /// and an `<accept_at>` exactly when an auto-accept time is set.
    pub fn validate_xml(&self) -> Result<(), GeectlError> {
        let xml = self.to_xml();
        let mut required = vec![
            "request/action",
            "request/action/target",
            "request/description",
        ];
        if self.accept_at.is_some() {
            required.push("request/accept_at");
        }
        check_well_formed(&xml, &required)?;
        if action_types(&xml)? != ["delete"] {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "malformed delete XML: expected exactly one delete action",
            ));
        }
        let expected = usize::from(self.accept_at.is_some());
        if xml.matches("<accept_at>").count() != expected
            || xml.matches("</accept_at>").count() != expected
        {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "malformed delete XML: <accept_at> does not match the opted-in auto-accept time",
            ));
        }
        Ok(())
    }
}

/// The UTC timestamp `hours` from now, in whole-second ISO-8601
/// with a `+00:00` offset. osc emits the same instant
/// typically with microseconds (`isoformat()` omits the fraction
/// when it lands on a whole second); geectl emits whole seconds.
/// The server stores its
/// own rendering of the value (no offset) on the request. The clock
/// read fails
/// only when the system clock predates the epoch; an hour count
/// that overflows the clock or lands past year 9999 is refused.
fn accept_at_in_hours(hours: u64) -> Result<String, GeectlError> {
    let too_many = || {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("auto-accept time overflows the clock: {hours} hours is too many"),
        )
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| {
            GeectlError::new(
                ErrorKind::InternalError,
                "system clock predates the Unix epoch; cannot compute an auto-accept time",
            )
        })?;
    let delta = hours.checked_mul(3600).ok_or_else(too_many)?;
    let secs = now.as_secs().checked_add(delta).ok_or_else(too_many)?;
    // `time` only represents years -9999..=9999, so an instant past
    // year 9999 — or a `secs` too large for i64 — fails the
    // conversion: the same refusal as the old year check.
    time::OffsetDateTime::from_unix_timestamp(i64::try_from(secs).map_err(|_| too_many())?)
        .map_err(|_| too_many())?;
    iso8601_utc_from_unix(secs).ok_or_else(too_many)
}

/// Format Unix `secs` as ISO-8601 UTC
/// (`2026-11-22T12:34:56+00:00`). The civil conversion is the `time`
/// crate's calendar, so leap years (including the 400-year rule)
/// fall out of it instead of a lookup table. Out-of-range instants
/// return `None` instead of saturating to a valid-looking epoch
/// date: the signature is fallible so a caller cannot silently
/// render the epoch for an instant the calendar cannot represent.
fn iso8601_utc_from_unix(secs: u64) -> Option<String> {
    let dt = time::OffsetDateTime::from_unix_timestamp_nanos(secs as i128 * 1_000_000_000).ok()?;
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    ))
}

/// The `type` attributes of the `<action>` elements in `xml`, in
/// order. Err when an action tag is unterminated or carries no type
/// — a generated document is never that shape, so it is malformed,
/// not skippable. Used by the maintenance payloads' `validate_xml`
/// to prove the rendered actions are the ones the payload claims.
fn action_types(xml: &str) -> Result<Vec<String>, GeectlError> {
    let malformed = || {
        GeectlError::new(
            ErrorKind::InvalidInput,
            "malformed request XML: action element without a type",
        )
    };
    let mut types = Vec::new();
    let mut rest = xml;
    while let Some(pos) = rest.find("<action") {
        let after_tag = &rest[pos + "<action".len()..];
        let Some(first) = after_tag.chars().next() else {
            break;
        };
        if !(first.is_whitespace() || first == '/' || first == '>') {
            rest = after_tag;
            continue;
        }
        let Some(end) = after_tag.find('>') else {
            return Err(malformed());
        };
        let Some(action_type) = action_tag_type(&after_tag[..end]) else {
            return Err(malformed());
        };
        types.push(action_type);
        rest = &after_tag[end..];
    }
    Ok(types)
}

/// Check that `xml` is well-formed: every tag is balanced and properly
/// nested, there is exactly one root element, and the element paths in
/// `required` are all present. Returns the first problem found. The
/// required paths are the caller's contract — a submit payload needs
/// its action/source/target/options/sourceupdate/description, a
/// maintenance incident its own shape — so the balance check is
/// shared and the structure check is per payload.
fn check_well_formed(xml: &str, required: &[&str]) -> Result<(), GeectlError> {
    let mut stack: Vec<String> = Vec::new();
    // The element path of each element, for the required-structure check.
    let mut paths: Vec<String> = Vec::new();
    let bytes = xml.as_bytes();
    let mut i = 0;
    let mut root_seen = false;
    while i < bytes.len() {
        let Some(open) = xml[i..].find('<') else {
            break;
        };
        // `start` is the position of this tag; `i` (the scan position)
        // only advances at the end of the iteration, after the tag.
        let start = i + open;
        let Some(close_rel) = xml[start..].find('>') else {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "malformed XML: unterminated tag",
            ));
        };
        let close = start + close_rel;
        let raw = &xml[start + 1..close];
        if raw.starts_with('?') || raw.starts_with('!') {
            // Declaration / comment / doctype: not generated here, but
            // tolerated so a strict checker does not reject a harmless
            // prefix.
            i = close + 1;
            continue;
        }
        if let Some(name) = raw.strip_prefix('/') {
            // Close tag: must match the innermost open tag.
            let name = name.trim();
            match stack.pop() {
                Some(open_name) if open_name == name => {}
                Some(open_name) => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "malformed XML: closing </{name}> does not match open <{open_name}>"
                        ),
                    ));
                }
                None => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!("malformed XML: closing </{name}> with nothing open"),
                    ));
                }
            }
        } else if let Some(without_slash) = raw.strip_suffix('/') {
            // Self-closing tag: no stack change. It is a leaf; record
            // its path for the structure check.
            let name = without_slash.split_whitespace().next().unwrap_or("");
            if name.is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "malformed XML: empty tag",
                ));
            }
            let mut path = stack.join("/");
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(name);
            paths.push(path);
        } else {
            // Open tag: push it. The tag name is the first word.
            let name = raw.split_whitespace().next().unwrap_or("");
            if name.is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    "malformed XML: empty tag",
                ));
            }
            if stack.is_empty() {
                if root_seen {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "malformed XML: more than one root element",
                    ));
                }
                root_seen = true;
            }
            stack.push(name.to_string());
            let path = stack.join("/");
            paths.push(path);
        }
        i = close + 1;
    }
    if !stack.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("malformed XML: unclosed tag(s): {}", stack.join(", ")),
        ));
    }
    if !root_seen {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "malformed XML: no root element",
        ));
    }
    // Required structure: exactly one root `request`, plus the
    // element paths the caller requires.
    let has = |path: &str| paths.iter().any(|p| p == path);
    if !has("request") {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "malformed request XML: root element is not <request>",
        ));
    }
    for path in required {
        if !has(path) {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!("malformed request XML: missing <{path}>"),
            ));
        }
    }
    Ok(())
}

/// The element paths a submit-request payload must carry, for
/// [`check_well_formed`]. `<options>` is not one of them: `Update`
/// renders no `<options>` element from a source that is not the
/// filer's branch project for the target (#738).
const SUBMIT_REQUIRED_PATHS: &[&str] = &[
    "request/action",
    "request/action/source",
    "request/action/target",
    "request/description",
];

/// The one read the filing path needs from the SCM side: the git
/// head a scmsync URL names. The filing path reads it through this
/// trait, never through a Gitea type, so `obs` does not depend on
/// `gitea`; `GiteaClient` implements it in `gitea.rs`.
pub trait ScmHead {
    /// The expected git head for `scmsync`: the commit the OBS
    /// side must carry for the source to be current.
    fn expected_head_for_scmsync(&self, scmsync: &str) -> Result<String, GeectlError>;
}

/// The failure of a maintainership read: the file could not
/// be read, or the file read but did not parse as a
/// maintainership document. The checker reports the two kinds
/// with different messages, so the distinction travels with the
/// error instead of living in the reader.
#[derive(Debug)]
pub enum MaintainershipReadError {
    /// The `_maintainership.json` file could not be read.
    Read(GeectlError),
    /// The file read but did not parse as a maintainership document.
    Parse(GeectlError),
}

/// The reads the forward check needs from the git side: the
/// maintainership entry for a repo, and the workflow config
/// beside it. The forward check reads them through this trait,
/// never through a Gitea type, so `obs` does not depend on
/// `gitea`; `GiteaClient` implements it in `gitea.rs`.
pub trait MaintainershipReader {
    /// The maintainership document for a repo at a ref: the
    /// project maintainers and the per-package maintainers. A
    /// repo without the file is `NotFound`, never an empty
    /// maintainership — the caller asked for that repo's
    /// maintainers.
    fn maintainership(
        &self,
        owner: &str,
        repo: &str,
        git_ref: Option<&str>,
    ) -> Result<Maintainership, MaintainershipReadError>;

    /// The workflow config body for a repo at a ref: `Ok(None)`
    /// when the repo carries no `workflow.config`.
    fn workflow_config(
        &self,
        owner: &str,
        repo: &str,
        git_ref: Option<&str>,
    ) -> Result<Option<String>, GeectlError>;
}

/// A lazy resolver for the expected head: resolving reads config,
/// so it runs only after the source is found git-backed (meta
/// `<scmsync>` or `_scmsync.obsinfo` fallback) — a malformed
/// config fails only a git-backed filing. `None` means no reader
/// is configured and the freshness check is off. The closure
/// takes the scmsync URL and returns the head it names.
pub type ScmHeadResolver<'a> = dyn Fn(&str) -> Result<Option<String>, GeectlError> + 'a;

/// Files a submit request through the OBS API, and refiles one over
/// an existing request.
///
/// The only filing path. In dry-run, [`SrFiling::file`] logs exactly
/// what would be filed and verifies the payload, and files nothing. In
/// live mode it POSTs the payload XML, then supersedes the open submit
/// requests for the payload's hop — the same source and target — from
/// the authenticated user with the new request id. [`SrFiling::refile`]
/// extends that path: it files the new request and supersedes the named
/// old one with it, plus every other open submit request for the
/// package — the new request is filed first, and only then are the old
/// ones superseded pointing at it, in that order.
/// What the source package's `_link` says about the target: the
/// link status the filing check resolves from the source listing's
/// `<linkinfo>`, before any validator runs, so a filing always
/// reports it — a source that links elsewhere, or whose link is
/// broken, is named in the plan and in the filed-request line,
/// never silently filed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceLinkStatus {
    /// The source links to the target project and package.
    LinksToTarget,
    /// The source links to a different project and package.
    LinksElsewhere { project: String, package: String },
    /// The source carries a `_link` the server cannot resolve:
    /// the expansion error, when the listing names one.
    LinkBroken { error: Option<String> },
    /// The source carries no `_link`.
    NoLink,
}

impl SourceLinkStatus {
    /// The machine-readable status string: `links_to_target`,
    /// `links_elsewhere`, `link_broken`, or `no_link`.
    pub fn as_str(&self) -> &'static str {
        match self {
            SourceLinkStatus::LinksToTarget => "links_to_target",
            SourceLinkStatus::LinksElsewhere { .. } => "links_elsewhere",
            SourceLinkStatus::LinkBroken { .. } => "link_broken",
            SourceLinkStatus::NoLink => "no_link",
        }
    }

    /// The human-readable line for the dry-run plan and the
    /// filed-request text: the link target, or why the link does
    /// not resolve.
    pub fn describe(&self) -> String {
        match self {
            SourceLinkStatus::LinksToTarget => "source links to the target".to_string(),
            SourceLinkStatus::LinksElsewhere { project, package } => {
                format!("source links to {project}/{package}, not the target")
            }
            SourceLinkStatus::LinkBroken { error: Some(error) } => {
                format!("source _link is broken: {error}")
            }
            SourceLinkStatus::LinkBroken { error: None } => {
                "source carries a _link the server cannot resolve".to_string()
            }
            SourceLinkStatus::NoLink => "source has no _link".to_string(),
        }
    }
}

pub struct SrFiling<'a> {
    obs: &'a ObsClient<'a>,
    scm_head: Option<&'a dyn ScmHead>,
    scm_head_resolver: Option<&'a ScmHeadResolver<'a>>,
    gitea: Option<&'a dyn OpenPrReader>,
    /// The error from building the Gitea client, when the caller
    /// tried and it failed: the skipped Gitea part of the warnings
    /// names the build error instead of the generic missing-client
    /// skip — see [`SrFiling::with_gitea_client_error`].
    gitea_client_error: Option<GeectlError>,
    dry_run: &'a DryRun,
    debug: Debug,
    /// The no-recorded-devel outcome of the last filing on this
    /// object, when the Factory target recorded no devel project:
    /// the dry-run path returns no `FiledRequest`, so the CLI
    /// reads the outcome here to render the remedy.
    no_recorded_devel: RefCell<Option<NoRecordedDevel>>,
    /// The other open submissions on the target package of the
    /// last filing on this object: the dry-run path returns no
    /// `FiledRequest`, so the CLI reads the outcome here to render
    /// the warnings.
    open_submission_warnings: RefCell<Vec<OpenSubmission>>,
    /// The source-vs-base validator outcome of the last filing on
    /// this object — the findings and the rules the registry could
    /// not run, together in one report: the dry-run path returns
    /// no `FiledRequest`, so the CLI reads the outcome here to
    /// render it. One cell, never two: clearing it clears both
    /// sides at once, so a reused filing cannot report a previous
    /// filing's findings beside the new filing's skips.
    validator_report: RefCell<ValidatorReport>,
    /// The source link status of the last filing on this object,
    /// resolved from the source listing's `<linkinfo>` by
    /// [`check_source_validators`]: the dry-run path returns no
    /// `FiledRequest`, so the CLI reads the status here to render
    /// it. Cleared with the report at check entry, so a reused
    /// filing never reports a previous filing's link beside the
    /// new filing's outcome — a skipped check leaves it `None`.
    link_status: RefCell<Option<SourceLinkStatus>>,
    /// The source-vs-base validator registry the filing check runs:
    /// mandatory — a filing is built with one, so no filing site
    /// can forget it and silently skip every source-vs-base check,
    /// the version downgrade guard included. The CLI wires the
    /// built-in registry; a validator is added by registering it
    /// there, never by touching the filing path.
    validators: ValidatorRegistry,
    /// Why the last filing's open-submission warnings are partial:
    /// one line per warnings read skipped or failed — the OBS
    /// search, the scmsync read, the Gitea read, or the missing
    /// client — so a live filing that renders `warnings: []` says
    /// the read was unavailable instead of reading as "checked,
    /// none open".
    open_submission_warnings_skipped: RefCell<Vec<String>>,
    /// Dep names the filer explicitly allows to be missing from
    /// Factory (`--allow-missing-factory-dep`): the new-dep check
    /// refuses any other missing dep, so a virtual provide or a
    /// dep that lands with the submission is named, never silently
    /// passed.
    allowed_missing_factory_deps: Vec<String>,
}

/// The change-devel coordinates: the proposed devel project and
/// package, and the package whose devel changes. The command that
/// records the devel is rendered from these by
/// [`change_devel_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoRecordedDevel {
    /// The project the submit came from.
    pub source_project: String,
    /// The package the submit came from.
    pub source_package: String,
    /// The project the submit targets.
    pub target_project: String,
    /// The package the submit targets.
    pub target_package: String,
    /// The source package is git-backed (scmsync): its devel
    /// record lives in the Factory git file, so a change_devel
    /// request cannot record it. None when the git-backed
    /// status could not be determined: the remediation then
    /// names neither the command nor the file.
    pub source_git_backed: Option<bool>,
}

impl NoRecordedDevel {
    /// The coordinates of a no-recorded-devel outcome. The
    /// git-backed status starts unknown: a site that probes it
    /// records the answer, and until it does the remediation
    /// names neither the command nor the file.
    pub fn new(
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
    ) -> Self {
        NoRecordedDevel {
            source_project: source_project.to_string(),
            source_package: source_package.to_string(),
            target_project: target_project.to_string(),
            target_package: target_package.to_string(),
            source_git_backed: None,
        }
    }

    /// Record the source package's git-backed status: Some(true)
    /// names the Factory git file instead of the change-devel
    /// command, Some(false) names the command, None names
    /// neither.
    pub fn with_source_git_backed(mut self, git_backed: Option<bool>) -> Self {
        self.source_git_backed = git_backed;
        self
    }

    /// The devel project the change-devel command proposes: the
    /// source project, unless it is a home/branch project, which
    /// is not a devel project — then there is no proposal and the
    /// command names a placeholder instead.
    pub fn proposed_devel_project(&self) -> Option<&str> {
        if self.source_project.starts_with("home:") || self.source_project.starts_with("branches:")
        {
            None
        } else {
            Some(&self.source_project)
        }
    }
}

/// The outcome of the source-freshness check on a filing: the check
/// ran, the source is not git-backed so there is nothing to check,
/// or the check was skipped because no Gitea client or token was
/// available to check with. A skip is reported in the filing
/// result, not only on the debug channel: a live filing whose
/// git-backed source could not be freshness-checked says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshnessOutcome {
    /// The source is git-backed and the OBS side carries the git head.
    Checked,
    /// The source meta carries no `<scmsync>`: not git-backed.
    NotGitBacked,
    /// The source is git-backed but no Gitea token is configured.
    SkippedNoToken,
    /// No Gitea client is wired into the filing path at all.
    SkippedNoClient,
}

impl FreshnessOutcome {
    /// The payload spelling: `checked`, `not_git_backed`,
    /// `skipped_no_token`, `skipped_no_client`.
    pub fn as_str(self) -> &'static str {
        match self {
            FreshnessOutcome::Checked => "checked",
            FreshnessOutcome::NotGitBacked => "not_git_backed",
            FreshnessOutcome::SkippedNoToken => "skipped_no_token",
            FreshnessOutcome::SkippedNoClient => "skipped_no_client",
        }
    }
}

/// The result of filing a submit request: the new request id, and
/// the open submit requests it superseded, in the order they were
/// superseded. Empty when nothing was open. The scope is the
/// payload's hop for every filing method: [`SrFiling::file`],
/// [`SrFiling::file_forward`], and [`SrFiling::refile`] supersede
/// only the open requests for the payload's hop from the
/// authenticated user — the named old request of a refile must be
/// for the same target, or the refile is refused. When the Factory
/// target recorded no devel project, the result also carries the
/// change-devel coordinates.
#[derive(Debug, PartialEq, Eq)]
pub struct FiledRequest {
    /// The new submit request id.
    pub id: String,
    /// The ids superseded with the new request, in supersede order.
    pub superseded: Vec<String>,
    /// The change-devel coordinates, when the Factory target
    /// recorded no devel project. `None` otherwise. New in this release:
    /// downstream struct literals name this field.
    pub no_recorded_devel: Option<NoRecordedDevel>,
    /// The source-freshness check outcome for this filing.
    pub freshness: FreshnessOutcome,
}

/// A filed maintenance incident request: the new id, and the open
/// maintenance incident requests it superseded (empty when none
/// were open). In dry-run the whole value is None — nothing was
/// filed or superseded.
#[derive(Debug, PartialEq, Eq)]
pub struct FiledMaintenanceIncident {
    /// The new maintenance incident request id.
    pub id: String,
    /// The ids superseded with the new request, in supersede order.
    pub superseded: Vec<String>,
}

/// Quote one word for a shell command: single-quote it, escaping
/// an embedded single quote, so a value can never split into
/// words or redirect.
pub(crate) fn shell_quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// The exact change-devel command that records the proposed
/// devel: complete and shell-safe, with the description the leaf
/// requires and `--live` so it files. The proposed devel is the
/// source project, or the `<devel-project>` placeholder when the
/// source is a home/branch project and proposes none.
pub(crate) fn change_devel_command(data: &NoRecordedDevel) -> String {
    let source_project = data.proposed_devel_project().unwrap_or("<devel-project>");
    let description = match data.proposed_devel_project() {
        Some(proposed) => format!(
            "Record {proposed} as the devel project of {}/{}",
            data.target_project, data.target_package
        ),
        None => format!(
            "Record the devel project of {}/{}",
            data.target_project, data.target_package
        ),
    };
    format!(
        "geectl request file-change-devel --source-project {} --source-package {} --target-project {} --target-package {} --description {} --live",
        shell_quote(source_project),
        shell_quote(&data.source_package),
        shell_quote(&data.target_project),
        shell_quote(&data.target_package),
        shell_quote(&description),
    )
}

/// The remediation line for a change-devel refusal: the exact
/// command, with a lead-in naming the state it fixes. When the
/// source package is git-backed the command cannot record it —
/// the git file does — so the line names the file instead and
/// the lead is dropped. The returned text carries no
/// `remediation:` prefix; the error renderer supplies it.
pub(crate) fn change_devel_remediation(data: &NoRecordedDevel, lead: &str) -> String {
    match data.source_git_backed {
        Some(true) => git_devel_remediation(data),
        Some(false) => format!("{lead} {}", change_devel_command(data)),
        None => unknown_git_backed_remediation(data),
    }
}

/// The remediation when the source's git-backed status could
/// not be determined: neither the change-devel command nor the
/// git file is named — the command is declined for a git-backed
/// source, and the file is wrong for one that is not.
pub(crate) fn unknown_git_backed_remediation(data: &NoRecordedDevel) -> String {
    format!(
        "the git-backed status of {}/{} could not be determined; check whether the source is git-backed before recording its devel project",
        data.source_project, data.source_package
    )
}

/// The remediation when the devel record lives in the Factory git
/// file: the record is maintained in `pkgs/_meta/devel_packages`,
/// never by a change_devel request. The sentence names the
/// Factory package whose devel the file records, and no
/// registration procedure — none is known.
pub(crate) fn git_devel_remediation(data: &NoRecordedDevel) -> String {
    format!(
        "the devel project of {}/{} is maintained in openSUSE:Factory pkgs/_meta/devel_packages, not by a change_devel request",
        data.target_project, data.target_package
    )
}

/// The outcome of the target devel-record check: the target
/// package records the source as its devel, the target package
/// does not exist yet and the first submission proceeds, the
/// target package records no devel project at all and the submit
/// proceeds — a Factory target with the change-devel command
/// named — or the check was skipped: a home/branch source filing
/// to a non-Factory target is never the recorded devel, and a
/// non-Factory dry-run without credentials has no authenticated
/// read to verify with. The Factory-record check reuses the same outcome: it verifies the target against the Factory record instead, and a target that can never be a devel project skips it. A skip is recorded in the dry-run plan,
/// not only on the debug channel.
enum TargetDevelCheck {
    /// The target package records the source as its devel project and package.
    RecordedDevelMatches,
    /// The target package does not exist yet.
    NoTargetPackage,
    /// The target package exists but records no devel project: the
    /// submit is allowed. A Factory target names the change-devel
    /// command that records the source as the devel; any other
    /// target proceeds with nothing recorded to verify against.
    NoRecordedDevel,
    /// The source is a home/branch project, not a devel project:
    /// it can never equal a recorded devel, so a non-Factory
    /// target is filed without verification.
    SkippedNonDevelSource,
    /// A non-Factory dry-run without credentials: the check needs
    /// an authenticated read, so the plan records the skip and the
    /// live filing verifies first.
    SkippedDryRunWithoutCredentials,
    /// A non-Factory target that can never be a devel project:
    /// a home or branch project, a staging project, or a release
    /// or maintenance project. The Factory record cannot name
    /// it, so the Factory-record check is skipped and the filing
    /// proceeds without it.
    SkippedNonDevelTarget,
}

/// The inputs to the shared devel-record comparison
/// ([`SrFiling::verify_recorded_devel`]): which record to read, what
/// it must name, and how a mismatch reads. The two callers differ
/// only in these inputs — the target record names the source, the
/// Factory record names the target — so the comparison itself is
/// spelled once.
struct RecordedDevelCheck<'a> {
    /// The project/package whose meta carries the record.
    meta_project: &'a str,
    meta_package: &'a str,
    /// The project/package the record must name.
    expected_project: &'a str,
    expected_package: &'a str,
    /// The filing source, "project/package", for refusal messages.
    source: &'a str,
    /// The filing target, "project/package", for refusal messages.
    target: &'a str,
    /// The "to {X}" of a meta-mismatch refusal: the target project
    /// for the target record, the full target for the Factory record.
    mismatch_target: &'a str,
    /// What the record should have named, for refusal messages.
    expected_desc: &'a str,
    /// The remediation a meta mismatch carries, if any: the Factory
    /// record names the change-devel command, the target record
    /// carries none.
    meta_mismatch_remediation: Option<String>,
    /// Whether a missing record falls back to the git index: always
    /// for the Factory record, only for a Factory target for the
    /// target record — the index is keyed by Factory package, so a
    /// non-Factory target never consults it.
    consult_git_index: bool,
}

/// Expand `%{name}` / `%name` in a name from the spec's `Name:`.
/// The same rule serves dep names and `%package -n` subpackage
/// names, so a subpackage the spec names one way is recognised
/// when a `Requires:` names it the other way. A bare `%name`
/// expands only when it stands alone — at the end of the string
/// or followed by a character that cannot continue a macro name.
/// A longer macro (`%namedir`, `%name2-doc`, `%name_suffix`) is
/// a different macro, not this spec's name, and stays unexpanded
/// so the dep is rejected as unresolvable rather than checked
/// under a wrong name.
fn expand_spec_name(name: &str, spec_name: Option<&str>) -> String {
    let Some(spec_name) = spec_name.filter(|name| !name.is_empty()) else {
        return name.to_string();
    };
    let mut expanded = String::with_capacity(name.len());
    let mut rest = name;
    while let Some(at) = rest.find('%') {
        expanded.push_str(&rest[..at]);
        rest = &rest[at..];
        if let Some(after) = rest.strip_prefix("%{name}") {
            expanded.push_str(spec_name);
            rest = after;
        } else if let Some(after) = rest.strip_prefix("%name") {
            let boundary = after
                .chars()
                .next()
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
            if boundary {
                expanded.push_str(spec_name);
            } else {
                expanded.push_str("%name");
            }
            rest = after;
        } else {
            expanded.push('%');
            rest = &rest[1..];
        }
    }
    expanded.push_str(rest);
    expanded
}

/// Pin a spec's own name-macros: expand `%{name}` / `%name`
/// in its `Requires:`, `Provides:` and subpackage names with
/// its own `Name:`, so the values stay correct when the spec
/// is merged with specs carrying another name (see
/// [`SpecInfo::merge`]).
fn pin_own_name_macros(info: &mut SpecInfo) {
    let name = info.name.clone();
    let name = name.as_deref();
    for value in &mut info.requires {
        *value = expand_spec_name(value, name);
    }
    for value in &mut info.provides {
        *value = expand_spec_name(value, name);
    }
    for sub in &mut info.subpackages {
        *sub = expand_spec_name(sub, name);
    }
}

/// A bare soname (`libfoo.so.1`, `libfoo.so`, `libfoo.so.1.2.3`):
/// a capability, not a package — no Factory package carries that
/// name, so it is exempt like any other capability.
fn is_soname(name: &str) -> bool {
    let Some((_, rest)) = name.split_once(".so") else {
        return false;
    };
    rest.is_empty()
        || (rest.starts_with('.') && rest[1..].chars().next().is_some_and(|c| c.is_ascii_digit()))
}

/// The package one dep expression names, when it names one:
/// the first token, with `%{name}` / `%name` expanded from the
/// spec's `Name:`. `None` for an expression that names no package —
/// a boolean dep (`(foo or bar)`), a file dep (`/usr/bin/foo`),
/// a capability (`pkgconfig(foo)`, `libfoo.so.1()(64bit)`, a bare
/// soname `libfoo.so.1`), or a macro that does not resolve
/// (`%{foo}-bar`). See [`dep_package_names`] for a whole
/// `Requires:` value.
fn dep_package_name(value: &str, spec_name: Option<&str>) -> Option<String> {
    let value = value.trim();
    if value.is_empty() || value.starts_with('(') {
        return None;
    }
    let name = value.split_whitespace().next()?;
    if name.contains('/') || name.contains('(') {
        return None;
    }
    // A version constraint glued to the name (`foo>=1.0`): the
    // name ends at the operator.
    let name = name.split(['=', '<', '>', '!']).next().unwrap_or(name);
    let expanded = expand_spec_name(name, spec_name);
    if expanded.is_empty() || expanded.contains('%') || is_soname(&expanded) {
        return None;
    }
    Some(expanded)
}

/// Split one `Requires:` (or `Provides:`) value into its dep
/// expressions: RPM lists are comma- or whitespace-separated
/// (`bar, baz`, `bar baz`, `bar >= 2.7, baz = 2.1`), and a version
/// constraint belongs to the dep before it. A parenthesised boolean
/// dep (`(foo or bar)`) stays whole — it names no package, and
/// [`dep_package_name`] rejects it as one expression. A whole-line
/// value must never be read as a single dep: every dep after the
/// first on a line would be silently dropped, and a first dep
/// followed by a comma (`bar,`) would fail the name check and drop
/// the whole line.
fn split_dep_expressions(value: &str) -> Vec<String> {
    // Phase one: split on top-level commas, tracking paren and
    // brace depth so a comma inside a boolean dep (`(foo or bar)`)
    // or a macro body (`%{?foo:bar, baz}`) never splits.
    let mut segments: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    for ch in value.chars() {
        match ch {
            '(' | '{' => {
                depth += 1;
                current.push(ch);
            }
            ')' | '}' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if depth == 0 => {
                segments.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    segments.push(current);
    // Phase two: within a segment, group whitespace-separated tokens
    // into expressions — a version operator and its version belong to
    // the dep before them — while keeping parenthesised tokens whole.
    let mut expressions: Vec<String> = Vec::new();
    for segment in segments {
        let mut tokens: Vec<String> = Vec::new();
        let mut token = String::new();
        let mut depth = 0usize;
        for ch in segment.chars() {
            match ch {
                '(' | '{' => {
                    depth += 1;
                    token.push(ch);
                }
                ')' | '}' => {
                    depth = depth.saturating_sub(1);
                    token.push(ch);
                }
                _ if ch.is_whitespace() && depth == 0 => {
                    if !token.is_empty() {
                        tokens.push(std::mem::take(&mut token));
                    }
                }
                _ => token.push(ch),
            }
        }
        if !token.is_empty() {
            tokens.push(token);
        }
        let mut expression = String::new();
        let mut expect_version = false;
        for token in tokens {
            if !expression.is_empty() && is_version_operator(&token) {
                expression.push(' ');
                expression.push_str(&token);
                expect_version = true;
                continue;
            }
            if expect_version {
                expression.push(' ');
                expression.push_str(&token);
                expect_version = false;
                expressions.push(std::mem::take(&mut expression));
                continue;
            }
            // A version operator glued to the version (`bar >=2.0`):
            // the token continues the dep before it.
            if !expression.is_empty() && token_starts_with_operator(&token) {
                expression.push(' ');
                expression.push_str(&token);
                expressions.push(std::mem::take(&mut expression));
                continue;
            }
            // A version operator glued to the name (`bar>= 2.0`):
            // the next token is its version, never a dep of its own.
            if !expression.is_empty() && expression_ends_with_operator(&expression) {
                expression.push(' ');
                expression.push_str(&token);
                expressions.push(std::mem::take(&mut expression));
                continue;
            }
            if !expression.is_empty() {
                expressions.push(std::mem::take(&mut expression));
            }
            expression = token;
        }
        if !expression.is_empty() {
            expressions.push(expression);
        }
    }
    expressions
}

/// A version comparison operator in a dep expression.
fn is_version_operator(token: &str) -> bool {
    matches!(token, "<" | "<=" | "=" | "==" | ">" | ">=" | "!=" | "<>")
}

/// A token that starts with a version operator: an operator glued
/// to its version (`>=2.0`).
fn token_starts_with_operator(token: &str) -> bool {
    token.starts_with(['<', '>', '=', '!'])
}

/// An expression that ends with a version operator: an operator
/// glued to its name (`bar>=`), whose version follows as the next
/// token.
fn expression_ends_with_operator(expression: &str) -> bool {
    expression.ends_with(['<', '>', '=', '!'])
}

/// The package names one `Requires:` (or `Provides:`) value names:
/// each dep expression in the list, parsed to a package name.
fn dep_package_names(value: &str, spec_name: Option<&str>) -> Vec<String> {
    split_dep_expressions(value)
        .iter()
        .filter_map(|expression| dep_package_name(expression, spec_name))
        .collect()
}

/// A hard dep the source spec adds over the target spec: its package
/// name, and whether every `Requires:` line naming it sits inside a
/// `%if` block — the condition is not evaluated (see
/// [`parse_spec`]), so a guarded dep is checked as if the condition
/// held.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NewHardDep {
    name: String,
    guarded: bool,
}

/// The hard dep names the source spec adds over the target spec:
/// `Requires:` values (any qualifier), split into their dep
/// expressions and parsed to package names, minus the names the
/// target already carries and the names the submitted package itself
/// provides (its own name, the main names of its other specs,
/// its subpackages, and what its specs `Provides:` — a new
/// subpackage is not in Factory until this submission lands).
/// Sorted by name, deduplicated; a dep named by both a guarded
/// and an unguarded line counts as unguarded.
fn new_hard_dep_names(source: &SpecInfo, target: &SpecInfo) -> Vec<NewHardDep> {
    let source_name = source.name.as_deref();
    let mut provided: HashSet<String> = HashSet::new();
    if let Some(name) = source_name {
        provided.insert(name.to_string());
    }
    // A second spec builds its own main package: its name is
    // provided by this submission too (see [`SpecInfo::merge`]).
    for name in &source.other_names {
        provided.insert(name.clone());
    }
    // A `%package -n %{name}-lang` name is stored verbatim by the
    // parser while `Requires:` expands it: expand with the same
    // rule before inserting, or the own subpackage is refused.
    for sub in &source.subpackages {
        provided.insert(expand_spec_name(sub, source_name));
    }
    for value in &source.provides {
        provided.extend(dep_package_names(value, source_name));
    }
    let target_names: HashSet<String> = target
        .requires
        .iter()
        .flat_map(|value| dep_package_names(value, target.name.as_deref()))
        .collect();
    let mut new: Vec<NewHardDep> = Vec::new();
    for (index, value) in source.requires.iter().enumerate() {
        let guarded = source
            .requires_conditional
            .get(index)
            .copied()
            .unwrap_or(false);
        for name in dep_package_names(value, source_name) {
            if target_names.contains(&name) || provided.contains(&name) {
                continue;
            }
            match new.iter_mut().find(|dep| dep.name == name) {
                Some(dep) => dep.guarded &= guarded,
                None => new.push(NewHardDep { name, guarded }),
            }
        }
    }
    new.sort_by(|a, b| a.name.cmp(&b.name));
    new
}

/// The kind of request being filed on the shared filing path, for
/// the dedup policy table: one variant per dedup behaviour, not per
/// caller — `Submit` serves `file` and `refile`, `Forward` serves
/// `file_forward`, so three call sites share the path and only these
/// two rows exist. The incident and the refuse-any leaves (release,
/// change-devel, add-role, delete) enforce their own dedup with their
/// own checks and have no row here. The shared path always supersedes
/// the filer's own open requests for the hop; a row varies only the
/// foreign handling and whether the post-create sweep runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DedupAction {
    Submit,
    Forward,
}

/// What filing does about an open request for the same hop filed by
/// someone else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForeignDedup {
    /// Refuse the filing before anything files, naming the open request.
    Refuse,
    /// File, then name the open request in the error after filing:
    /// the duplicate stands.
    Name,
}

/// One row of the dedup policy table: what the shared filing path
/// does about an already-open request for the same hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DedupPolicy {
    foreign: ForeignDedup,
    /// Whether the filing re-reads the open requests after the
    /// create and supersedes own ones the pre-create read did not
    /// see (the post-create sweep).
    sweep: bool,
}

/// The one dedup policy table for the shared filing path: each
/// caller's behaviour for an already-open request for the same hop
/// is one row here, not a per-leaf decision. Submit is the only
/// caller that files over a foreign duplicate — it names the
/// duplicate after filing, so the filer sees it — while Forward
/// refuses a foreign duplicate before filing; both run the
/// post-create sweep.
fn dedup_policy_for(action: DedupAction) -> DedupPolicy {
    match action {
        DedupAction::Submit => DedupPolicy {
            foreign: ForeignDedup::Name,
            sweep: true,
        },
        DedupAction::Forward => DedupPolicy {
            foreign: ForeignDedup::Refuse,
            sweep: true,
        },
    }
}
/// The sweep-failure advice for a maintenance incident: with token
/// credentials a re-run cannot converge, so the advice names the
/// search that lists the open incidents for the source instead of
/// naming an id the read never saw.
fn incident_sweep_advice(target: &ActionTarget<'_>, token: bool) -> String {
    if token {
        format!(
            "supersede the older open incident manually with the new id — its id is unknown because the re-read failed; list the open incidents for this source with `geectl request search --type maintenance_incident --state new --state review --target-project {} --source-package {}` and supersede the older one: the pre-create check refuses while an open incident stands",
            target.target_project,
            target.source_package.unwrap_or_default(),
        )
    } else {
        "re-run the filing and the pre-create check supersedes the older open incident".to_string()
    }
}

/// The wording of a sweep-read-failure report: `kind` names the
/// request ("submit request", "maintenance incident request"),
/// `open_noun` the open requests the sweep re-reads ("submit
/// requests", "incidents"), `advice` how to converge, and
/// `action_type` the foreign requests' type in the report line.
/// One value per filing leaf.
struct SweepReport<'a> {
    kind: &'a str,
    open_noun: &'a str,
    advice: &'a str,
    action_type: &'a str,
}

impl<'a> SrFiling<'a> {
    /// Build a filing: the validator registry is a constructor
    /// argument, not an optional wiring — a filing without one
    /// cannot be built, so no filing site can forget it.
    pub fn new(obs: &'a ObsClient<'a>, dry_run: &'a DryRun, validators: ValidatorRegistry) -> Self {
        SrFiling {
            obs,
            scm_head: None,
            scm_head_resolver: None,
            gitea: None,
            gitea_client_error: None,
            dry_run,
            debug: Debug::disabled(),
            no_recorded_devel: RefCell::new(None),
            open_submission_warnings: RefCell::new(Vec::new()),
            open_submission_warnings_skipped: RefCell::new(Vec::new()),
            validator_report: RefCell::new(ValidatorReport::empty()),
            link_status: RefCell::new(None),
            validators,
            allowed_missing_factory_deps: Vec::new(),
        }
    }

    /// Report the channel's filing decision lines to `debug`
    /// instead of dropping them. The sink is off by default; the
    /// caller that owns the debug channel passes its sink here.
    pub fn with_debug(mut self, debug: Debug) -> Self {
        self.debug = debug;
        self
    }

    /// Wire the SCM head reader the freshness check reads the git
    /// head through. `None` (the default) leaves the check off: a
    /// filing without a reader proceeds exactly as before, and the
    /// skip is recorded on the debug channel — see
    /// [`SrFiling::check_source_freshness`]. An explicit reader wins
    /// over the resolver wired by [`SrFiling::with_scm_head_resolver`].
    pub fn with_scm_head(mut self, scm_head: Option<&'a dyn ScmHead>) -> Self {
        self.scm_head = scm_head;
        self
    }

    /// Wire the resolver the freshness check reads the expected
    /// head through — lazily, only after the source is found
    /// git-backed (meta `<scmsync>` or `_scmsync.obsinfo`
    /// fallback). The caller builds no reader up front: a
    /// malformed `gitea_url`/instance config must not fail an
    /// OBS-native filing that never reaches the SCM side. See
    /// [`SrFiling::check_source_freshness`].
    pub fn with_scm_head_resolver(mut self, resolver: Option<&'a ScmHeadResolver<'a>>) -> Self {
        self.scm_head_resolver = resolver;
        self
    }

    /// Allow these dep names to be missing from Factory in the
    /// new-dep check: the filer names each one, so a virtual
    /// provide (satisfiable without a same-named Factory package)
    /// or a dep that lands with the submission files explicitly.
    /// Anything else missing still refuses the filing.
    pub fn with_allowed_missing_factory_deps(mut self, deps: &[String]) -> Self {
        self.allowed_missing_factory_deps = deps.to_vec();
        self
    }

    /// The no-recorded-devel outcome of the last filing on this
    /// object, if the Factory target recorded no devel project.
    pub fn no_recorded_devel(&self) -> Option<NoRecordedDevel> {
        self.no_recorded_devel.borrow().clone()
    }

    /// Wire the Gitea client the open-submission warnings read
    /// the target package's pull requests through. `None` (the
    /// default) leaves the Gitea part of the warnings off: a
    /// filing without a client proceeds exactly as before, and
    /// the skip is recorded on the filing — see
    /// [`SrFiling::open_submission_warnings_for`].
    pub fn with_gitea_client(mut self, gitea: Option<&'a dyn OpenPrReader>) -> Self {
        self.gitea = gitea;
        self
    }

    /// Wire the error from building the Gitea client the warnings
    /// read would have used: when the client failed to build, the
    /// skipped Gitea part names the build error instead of the
    /// generic missing-client skip — the actionable cause (a
    /// missing token, a malformed instance) instead of a shrug.
    pub fn with_gitea_client_error(mut self, err: Option<GeectlError>) -> Self {
        self.gitea_client_error = err;
        self
    }

    /// The other open submissions on the target package of the
    /// last filing on this object, in either mode: live the
    /// filing result carries them too, dry-run only this record
    /// has them.
    pub fn open_submission_warnings(&self) -> Vec<OpenSubmission> {
        self.open_submission_warnings.borrow().clone()
    }

    /// Why the last filing's open-submission warnings are partial:
    /// one line per warnings read skipped or failed. Empty when the
    /// read ran whole — every part read, or no part established
    /// to read. With no Gitea client wired in the Gitea part is
    /// recorded as skipped without establishing whether the package
    /// names a repo — the filing reads no target meta for a part
    /// it has no client to read — so the warnings may be
    /// incomplete; with a client the filing establishes repo-ness
    /// and stays silent when there is none.
    pub fn open_submission_warnings_skipped(&self) -> Vec<String> {
        self.open_submission_warnings_skipped.borrow().clone()
    }

    /// The source-vs-base validator outcome of the last filing on
    /// this object, in either mode: live the filing proceeds with
    /// it recorded, dry-run only this record has it.
    pub fn validator_report(&self) -> ValidatorReport {
        self.validator_report.borrow().clone()
    }

    /// The source-vs-base validator findings of the last filing
    /// on this object, in either mode: live the filing proceeds
    /// with them recorded, dry-run only this record has them.
    pub fn validator_findings(&self) -> Vec<Finding> {
        self.validator_report.borrow().findings.clone()
    }

    /// The rules the registry could not run over the file sets of
    /// the last filing, in either mode — the counterpart of
    /// [`Self::validator_findings`] for the rules that never ran.
    pub fn validator_skipped(&self) -> Vec<String> {
        self.validator_report.borrow().skipped.clone()
    }

    /// The source link status of the last filing on this object,
    /// in either mode: live the filing proceeds with it recorded,
    /// dry-run only this record has it. `None` when the check
    /// never read the source listing — no credentials, or no
    /// source package.
    pub fn source_link_status(&self) -> Option<SourceLinkStatus> {
        self.link_status.borrow().clone()
    }

    /// The other open submissions on the target package, as
    /// warnings for the filing: the open submit requests naming
    /// the package as target or source — other than the payload's
    /// own hop, whose open requests the filing supersedes — and
    /// the open pull requests on the repo the target package's
    /// scmsync names. Advisory throughout: an unreadable OBS
    /// search, scmsync read, or Gitea read leaves the warnings
    /// empty and the filing proceeds — the skip is recorded on
    /// the filing, so the JSON and the text name it instead of
    /// reading as "checked, none open", and on the debug channel,
    /// and in dry-run on the plan. With no Gitea client wired in
    /// the Gitea part is skipped without establishing whether the
    /// package names a repo — the filing reads no target meta
    /// for a part it has no client to read — and without OBS
    /// credentials there is no search to run.
    /// Record why a warnings read was skipped or failed, one
    /// line: terminal controls stripped and newlines flattened,
    /// so the reason renders whole in the JSON and the text alike.
    /// Returns the recorded line, so the dry-run note carries the
    /// same flattened text.
    fn record_warnings_skipped(&self, reason: &str) -> String {
        let reason = strip_terminal_controls(reason).replace('\n', " ");
        self.open_submission_warnings_skipped
            .borrow_mut()
            .push(reason.clone());
        reason
    }

    fn open_submission_warnings_for(
        &self,
        payload: &SrPayload,
        exclude_ids: &[u64],
    ) -> Vec<OpenSubmission> {
        self.open_submission_warnings_skipped.borrow_mut().clear();
        if !self.obs.has_auth() {
            self.record_warnings_skipped(
                "open-submission warnings unavailable: no OBS credentials",
            );
            if self.dry_run.enabled() {
                self.dry_run.note(
                    "open-submission warnings skipped: no OBS credentials in dry-run; the live filing names them",
                );
            }
            return Vec::new();
        }
        let mut warnings = match open_obs_submissions(
            self.obs,
            &payload.target_project,
            &payload.target_package,
            Some((
                &payload.source_project,
                &payload.source_package,
                &payload.target_project,
                &payload.target_package,
            )),
            exclude_ids,
        ) {
            Ok(answer) => answer.warnings(),
            Err(err) => {
                let reason =
                    format!("open-submission warnings unavailable: the OBS search failed: {err}");
                let reason = self.record_warnings_skipped(&reason);
                self.debug.emit(&format!(
                    "decision: skipping the open-submission warnings for {}/{}: the OBS search failed: {err}",
                    payload.target_project, payload.target_package
                ));
                if self.dry_run.enabled() {
                    self.dry_run.note(&reason);
                }
                Vec::new()
            }
        };
        if let Some(gitea) = self.gitea {
            match package_repo_scmsync(self.obs, &payload.target_project, &payload.target_package) {
                Ok(Some(scmsync)) => match gitea.open_submissions_for_scmsync(&scmsync) {
                    Ok(mut prs) => warnings.append(&mut prs),
                    Err(err) => {
                        let reason = format!(
                            "open-pull-request warnings unavailable: the Gitea read failed: {err}"
                        );
                        let reason = self.record_warnings_skipped(&reason);
                        self.debug.emit(&format!(
                            "decision: skipping the open-pull-request warnings for {}/{}: the Gitea read failed: {err}",
                            payload.target_project, payload.target_package
                        ));
                        if self.dry_run.enabled() {
                            self.dry_run.note(&reason);
                        }
                    }
                },
                Ok(None) => {}
                Err(err) => {
                    let reason = format!(
                        "open-pull-request warnings unavailable: the scmsync read failed: {err}"
                    );
                    let reason = self.record_warnings_skipped(&reason);
                    self.debug.emit(&format!(
                        "decision: skipping the open-pull-request warnings for {}/{}: the scmsync read failed: {err}",
                        payload.target_project, payload.target_package
                    ));
                    if self.dry_run.enabled() {
                        self.dry_run.note(&reason);
                    }
                }
            }
        } else {
            // Without a client the Gitea part is skipped without
            // establishing whether the package names a repo: the
            // filing reads no target meta for a part it has no
            // client to read, so the warnings may be incomplete —
            // the skip is recorded, and the JSON and the text name
            // it. With a client the filing establishes repo-ness
            // and stays silent when there is no repo. The same
            // stance as the freshness check, which records
            // SkippedNoClient before any read.
            self.debug.emit(&format!(
                "decision: skipping the open-pull-request warnings for {}/{}: no Gitea client wired in",
                payload.target_project, payload.target_package
            ));
            // The skip names the build error when the caller tried
            // to build a client and it failed: the actionable cause
            // (a missing token, a malformed instance) instead of the
            // generic missing-client skip.
            let reason = match &self.gitea_client_error {
                Some(err) => {
                    format!("open-pull-request warnings unavailable: no Gitea client: {err}")
                }
                None => {
                    "open-pull-request warnings unavailable: no Gitea client wired in".to_string()
                }
            };
            let reason = self.record_warnings_skipped(&reason);
            if self.dry_run.enabled() {
                self.dry_run.note(&reason);
            }
        }
        warnings
    }

    /// File `payload`. Returns the filed request in live mode, or
    /// None in dry-run (nothing was filed). The payload is validated
    /// before either path is taken. In live mode the filing
    /// supersedes the open submit requests for the payload's hop —
    /// the same source and target in one action — from the
    /// authenticated user: the new request is filed first, and only
    /// then is each open one superseded pointing at it, so
    /// `superseded_by` always names a request that exists. A second
    /// filing at the same head files and supersedes again — the
    /// supersede is unconditional within the hop. An open request
    /// for the same package from another source, or aimed at
    /// another target, stays open: the supersede is scoped to the
    /// hop like the forward's, never the whole package. The payload
    /// carries `opt_sourceupdate="cleanup"` by default for a home source, so OBS
    /// deletes the source branch when the request is accepted; see
    /// [`SrPayload::without_cleanup`] for the opt-out.
    pub fn file(&self, payload: &SrPayload) -> Result<Option<FiledRequest>, GeectlError> {
        let supersede_note = format!(
            "would: supersede the open submit request from {}/{} to {}/{} with the new request",
            payload.source_project,
            payload.source_package,
            payload.target_project,
            payload.target_package
        );
        self.file_with_supersede(
            DedupAction::Submit,
            payload,
            &[],
            &[supersede_note],
            (&payload.source_project, &payload.source_package),
            // A `request file` filing verifies the devel target.
            true,
        )
    }

    /// Refuse a forward when an identical one is already open
    /// from someone else: the server refuses the duplicate with a
    /// 403, so refuse here instead, naming the open request, so
    /// the filer can look at it first. Own open forwards are not
    /// refused — the filing below supersedes them. With token
    /// credentials the username is unknown, so any open forward
    /// refuses: failing closed beats filing a duplicate the server
    /// rejects. The search scopes source/target/type/state
    /// server-side, and the hop is re-checked per action
    /// client-side, so a multi-action request cannot match by
    /// spreading the hop across actions.
    /// This is the Forward row of the dedup policy table
    /// ([`dedup_policy_for`]): foreign Refuse, and the post-create
    /// sweep runs.
    /// Run a server-side dedup check that needs credentials, or skip
    /// it with a plan note when a credential-less dry-run cannot run
    /// it: the plan records the skip instead of printing "would
    /// file" for a filing the live run would refuse. Live mode
    /// always runs the check — without credentials the search fails
    /// closed. Returns the check's value when it ran, `None` when it
    /// was skipped, so the caller drops the "(unverified: dry-run
    /// does not check ...)" qualifier from its plan text when the
    /// check ran.
    fn dedup_check_or_skip_in_dry_run<T>(
        &self,
        skipped_note: &str,
        check: impl FnOnce() -> Result<T, GeectlError>,
    ) -> Result<Option<T>, GeectlError> {
        if self.dry_run.enabled() && !self.obs.has_auth() {
            self.dry_run.note(skipped_note);
            return Ok(None);
        }
        Ok(Some(check()?))
    }

    fn refuse_foreign_open_forward(&self, payload: &SrPayload) -> Result<(), GeectlError> {
        let search = RequestSearch::new()
            .source_projects(vec![payload.source_project.clone()])
            .source_packages(vec![payload.source_package.clone()])
            .target_projects(vec![payload.target_project.clone()])
            .target_packages(vec![payload.target_package.clone()])
            .types(vec!["submit".to_string()])
            .states(RequestState::OPEN_STATES.to_vec());
        let open = self.obs.search_requests(&search)?;
        let mine = self.obs.credentials().username();
        for request in open {
            let names_hop = request.actions.iter().any(|action| match action {
                RequestAction::Submit {
                    source_project,
                    source_package,
                    target_project,
                    target_package,
                    ..
                } => {
                    source_project == &payload.source_project
                        && source_package == &payload.source_package
                        && target_project.as_deref() == Some(payload.target_project.as_str())
                        && target_package.as_deref() == Some(payload.target_package.as_str())
                }
                _ => false,
            });
            if !names_hop {
                continue;
            }
            if Some(request.creator.as_str()) == mine {
                continue;
            }
            return Err(GeectlError::new(
                ErrorKind::AlreadyExists,
                format!(
                    "cannot file a forward from {}/{} to {}/{}: open forward {} by {} already exists for the same hop; file against it or wait for it to resolve instead of filing a duplicate",
                    payload.source_project,
                    payload.source_package,
                    payload.target_project,
                    payload.target_package,
                    request.id,
                    request.creator,
                ),
            ));
        }
        Ok(())
    }

    /// File `payload` for a forward: like [`SrFiling::file`], but the
    /// supersede is scoped to the payload's hop — source and target
    /// in one action — so an earlier forward for the same hop is
    /// superseded, never an open request for the same package aimed
    /// elsewhere (a staging flow, another devel target, another
    /// source). The forward fires on every default accept, so the
    /// unscoped supersede-all would close unrelated requests on
    /// every accept.
    pub fn file_forward(&self, payload: &SrPayload) -> Result<Option<FiledRequest>, GeectlError> {
        // The cleanup scope runs before the open-forward guard
        // search: a refused forward reads nothing.
        payload.check_cleanup_scope()?;
        // A forward filed while an identical one is already open
        // is refused by the server with a 403; refuse it here
        // instead, naming the open request. The guard runs on the
        // dry-run path too: a plan must refuse a filing the live
        // guard would refuse, so the Gitea merge preflight — which
        // runs the forward in dry-run — catches it before the
        // irreversible merge. Without credentials a dry-run cannot
        // run the search, so it records the skip in the plan.
        // The Forward row of the dedup policy table
        // ([`dedup_policy_for`]) reads foreign Refuse, so the
        // pre-create check runs: a foreign open forward refuses
        // before anything files, and the post-create sweep reports
        // one that lands between the check and the create.
        if dedup_policy_for(DedupAction::Forward).foreign == ForeignDedup::Refuse {
            self.dedup_check_or_skip_in_dry_run(
                "open-forward check skipped: no OBS credentials in dry-run; the live filing checks for an open forward for the same hop first",
                || self.refuse_foreign_open_forward(payload),
            )?;
        }
        let supersede_note = format!(
            "would: supersede the open forward from {}/{} to {}/{} with the new request",
            payload.source_project,
            payload.source_package,
            payload.target_project,
            payload.target_package
        );
        self.file_with_supersede(
            DedupAction::Forward,
            payload,
            &[],
            &[supersede_note],
            (&payload.source_project, &payload.source_package),
            // A forward carries its own verification: the hop
            // resolution already verified the source against the
            // link parent's recorded devel.
            false,
        )
    }

    /// File `payload` as a new submit request and supersede `old_id`
    /// with it, plus every other open submit request for the same hop
    /// from the authenticated user: the full refile flow. The named
    /// old request must be an open submit request for the payload's
    /// target — the same target project and package in one action —
    /// or the refile is refused before anything is filed, so a refile
    /// can never supersede a request aimed at another target with
    /// it. The source may differ: a refile from a re-branched source
    /// supersedes the old request for the same target. Returns the
    /// filed request in live mode, or None in dry-run (nothing was
    /// filed or superseded).
    ///
    /// Branch deletion of the OLD branch is NOT part of this method:
    /// the old branch stays until the caller deletes it explicitly
    /// with [`ObsClient::delete_package`], once the new request is
    /// resolved (or the old branch is otherwise safe to drop). A
    /// superseded request never reaches accept, so the server-side
    /// cleanup never runs for the old branch — only the NEW branch
    /// dies on accept, by the payload's default cleanup for a home
    /// source (a non-home source files with `update`, so its branch
    /// survives). The full sequence is: file -> supersede -> delete
    /// old branch.
    pub fn refile(
        &self,
        payload: &SrPayload,
        old_id: &str,
    ) -> Result<Option<FiledRequest>, GeectlError> {
        // Validate the old id before filing anything: a malformed id
        // must not leave a filed-but-unlinked new request behind.
        let old = validate_request_id(old_id)?;
        let supersede_notes = vec![
            format!("would: supersede submit request {old} with the new request (unverified: dry-run does not check the old request is open for this target)"),
            format!(
                "would: supersede all other open submit requests from {}/{} to {}/{} with the new request",
                payload.source_project,
                payload.source_package,
                payload.target_project,
                payload.target_package
            ),
        ];
        self.file_with_supersede(
            DedupAction::Submit,
            payload,
            &[old_id.to_string()],
            &supersede_notes,
            (&payload.source_project, &payload.source_package),
            // A refile is a `request file` filing: it verifies the
            // devel target like `file` does.
            true,
        )
    }

    /// The shared refile validation skeleton: the old request must
    /// be open and name this payload's target, or the refile refuses
    /// before anything is filed, naming what the old request is
    /// actually for. The per-kind target matching and the "actual"
    /// description stay in the callers — only the open check, the
    /// accept, and the refusal are shared. `actual` runs only on the
    /// refusal path.
    fn validate_refile_target(
        request: &Request,
        old_id: &str,
        kind: &str,
        filing: &str,
        names_target: bool,
        actual: impl FnOnce() -> String,
    ) -> Result<(), GeectlError> {
        if request.state.name.is_open() && names_target {
            return Ok(());
        }
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "cannot supersede {kind} request {old_id} with a filing {filing}: request {old_id} is {} for {}",
                request.state.name.as_str(),
                actual(),
            ),
        ))
    }

    /// Check the named request a refile supersedes names the
    /// payload's target: it must be an open (`new` or `review`)
    /// submit request with one submit action to the payload's
    /// target. Anything else — another target, another action
    /// type, a closed state — refuses the refile before anything
    /// is filed, so a refile can never supersede a request aimed
    /// at another target with it. The source may differ: a refile
    /// from a re-branched source names the same target. Live-only:
    /// the read runs after the dry-run branch, so a dry-run plan
    /// lists the supersede without reading the old request.
    fn validate_refile_old_id(&self, payload: &SrPayload, old_id: &str) -> Result<(), GeectlError> {
        let request = self.obs.show_request(old_id)?;
        let names_target = request.actions.iter().any(|action| match action {
            RequestAction::Submit {
                target_project,
                target_package,
                ..
            } => {
                target_project.as_deref() == Some(payload.target_project.as_str())
                    && target_package.as_deref() == Some(payload.target_package.as_str())
            }
            _ => false,
        });
        Self::validate_refile_target(
            &request,
            old_id,
            "submit",
            &format!(
                "from {}/{} to {}/{}",
                payload.source_project,
                payload.source_package,
                payload.target_project,
                payload.target_package
            ),
            names_target,
            || match request.actions.iter().find_map(|action| match action {
                RequestAction::Submit {
                    source_project,
                    source_package,
                    target_project,
                    target_package,
                    ..
                } => Some((
                    source_project,
                    source_package,
                    target_project,
                    target_package,
                )),
                _ => None,
            }) {
                Some((source_project, source_package, target_project, target_package)) => {
                    match (target_project, target_package) {
                        (Some(target_project), Some(target_package)) => {
                            format!("{source_project}/{source_package} to {target_project}/{target_package}")
                        }
                        _ => format!("{source_project}/{source_package} with no target"),
                    }
                }
                None => "no submit action".to_string(),
            },
        )
    }

    /// Check the named request a maintenance refile supersedes names
    /// the payload's target: it must be an open (`new` or `review`)
    /// maintenance incident request whose incident actions all name
    /// the payload's target project and one of its source packages.
    /// Anything else — another target, another package, another action
    /// type, a closed state — refuses the refile before anything is
    /// filed, so a refile can never supersede a request aimed at
    /// another incident with it. The source project may differ: a
    /// refile from a re-branched source names the same target. The
    /// release project cannot be checked here: the parsed action
    /// carries none, so the target and source package are the check.
    /// Live-only: the read runs after the dry-run branch, so a dry-run
    /// plan lists the supersede without reading the old request.
    fn validate_refile_maintenance_old_id(
        &self,
        payload: &MaintenanceIncidentPayload,
        old_id: &str,
    ) -> Result<(), GeectlError> {
        let request = self.obs.show_request(old_id)?;
        let incident_actions = request.actions.iter().filter_map(|action| match action {
            RequestAction::MaintenanceIncident {
                source_package,
                target_project,
                ..
            } => Some((source_package, target_project)),
            _ => None,
        });
        let names_target = {
            let mut any = false;
            let mut all = true;
            for (source_package, target_project) in incident_actions {
                any = true;
                let package_matches = source_package
                    .as_deref()
                    .is_some_and(|package| payload.source_packages.iter().any(|p| p == package));
                if target_project != &payload.target_project || !package_matches {
                    all = false;
                }
            }
            any && all
        };
        Self::validate_refile_target(
            &request,
            old_id,
            "maintenance incident",
            &format!(
                "from {}/{} to {}",
                payload.source_project,
                payload.source_packages.join(", "),
                payload.target_project
            ),
            names_target,
            || match request.actions.iter().find_map(|action| match action {
                RequestAction::MaintenanceIncident {
                    source_project,
                    source_package,
                    target_project,
                    ..
                } => Some((source_project, source_package, target_project)),
                _ => None,
            }) {
                Some((source_project, source_package, target_project)) => match source_package {
                    Some(source_package) => {
                        format!("{source_project}/{source_package} to {target_project}")
                    }
                    None => format!("{source_project} to {target_project}"),
                },
                None => "no maintenance incident action".to_string(),
            },
        )
    }

    /// File `payload` and supersede the open submit requests for
    /// the payload's hop from the authenticated user, plus `extra`
    /// (the named request a refile supersedes), the named request
    /// first. The open-request search is scoped to the hop —
    /// `hop_source` with the payload's target in one action — so a
    /// filing supersedes an earlier request for the same hop, never
    /// an open request for the same package aimed elsewhere. The
    /// named requests are validated against the target before
    /// anything is filed (see [`SrFiling::validate_refile_old_id`]).
    /// Returns the filed request in live mode, or None in dry-run.
    /// In dry-run nothing is filed: the plan records the supersede
    /// as `dry_run_supersede` lines against the package, not as ids.
    /// Every target's devel record is verified on the dry-run
    /// path too, when the check applies: the authenticated read
    /// runs before the plan prints, a refusal errors out, and the
    /// plan records the outcome — or the skip, for a home/branch
    /// source to a non-Factory target and for a non-Factory
    /// dry-run without credentials. A non-Factory target that
    /// could be a devel project is also verified against the
    /// Factory record, which must name the target as the
    /// package's devel when it records one; a target that can
    /// never be a devel project skips that check. A forward
    /// skips the Factory-record check: the forward path already
    /// verifies the source against the link parent's recorded
    /// devel when it resolves the hop.
    /// A scmsync-fed target is refused on the live path only:
    /// after the dry-run branch, the target project meta is read
    /// authenticated, and a `<scmsync>` on it refuses the filing,
    /// naming the target — a dry-run plan still prints "would
    /// file", like the freshness check below.
    /// In live mode the order is the guarantee: the new
    /// request is filed FIRST, and only then is each open one
    /// superseded pointing at it, so `superseded_by` always names a
    /// request that exists. (The API does not verify the replacement
    /// exists — it only checks the number is positive — so filing
    /// first is what makes the link real. osc files first too, in
    /// `submitreq --supersede`.)
    ///
    /// If superseding fails after the new request is filed, the error
    /// names the new id: the requests not yet superseded are still
    /// open and the new one unlinked, and the caller finishes the
    /// supersede manually. That is a deliberate divergence from osc,
    /// which supersedes with `can_fail=True` and only warns — a
    /// half-done refile passing silently is a failed refile that
    /// reads as a success.
    fn file_with_supersede(
        &self,
        action: DedupAction,
        payload: &SrPayload,
        extra: &[String],
        dry_run_supersede: &[String],
        hop_source: (&str, &str),
        verify_devel_target: bool,
    ) -> Result<Option<FiledRequest>, GeectlError> {
        let policy = dedup_policy_for(action);
        // The payload is validated on the filing path, not only at
        // construction: the semantic checks run here as well as the
        // XML check, so a payload that reaches filing is a valid
        // payload by both measures. The cleanup scope runs here too,
        // before the dry-run branch: a dry-run plan never prints
        // "would file" for a filing this refuses.
        payload.validate_semantics()?;
        payload.validate_xml()?;
        payload.check_cleanup_scope()?;
        // A target files from the recorded devel project and
        // package when one is recorded; with no devel recorded a
        // Factory filing proceeds and the output names the
        // change-devel command, any other target proceeds with
        // nothing to verify against. A home/branch source files
        // to a non-Factory target without verification — it can
        // never equal a recorded devel — and a non-Factory
        // dry-run without credentials plans with a note instead
        // of verifying. The check runs here, before the dry-run
        // branch, so a dry-run plan never prints "would file"
        // for a submission the check refuses; the outcome is
        // recorded in the plan.
        let target_check = self.check_target(payload)?;
        // A non-Factory target that could be a devel project is
        // also verified against the Factory package meta, which
        // must record the target as the package's devel when it
        // records one. The arm runs only when the caller asks
        // for it and only for plausible devel targets: a forward
        // skips it, and a home or branch project, a staging
        // project, or a release or maintenance project is never
        // a devel, so the Factory record cannot name it. The
        // check runs here, before the dry-run branch, like the
        // target check above.
        let factory_record_check =
            if payload.target_project != FACTORY_PROJECT && verify_devel_target {
                Some(self.check_factory_record(payload)?)
            } else {
                None
            };
        // The no-recorded-devel outcome, recorded for the caller:
        // the live path carries it in `FiledRequest`, the dry-run
        // path returns none, so the CLI reads it here. Only a
        // Factory target names the command: any other target with
        // no recorded devel proceeds with nothing to record.
        // A Factory target names the source as the proposed
        // devel; a non-Factory target with no Factory record
        // names the target — the command records the target as
        // the devel of the Factory package, the same coordinates
        // the refusal names. When the proposed devel is
        // git-backed the coordinates name the git file instead:
        // a change_devel request cannot record it, and the
        // check that reads the git state must not lose the
        // coordinates when it fails — the flag only chooses the
        // remediation wording, so a status that cannot be
        // determined reads as unknown and names neither the
        // command nor the file.
        let no_recorded_devel = if payload.target_project == FACTORY_PROJECT
            && matches!(target_check, TargetDevelCheck::NoRecordedDevel)
        {
            Some(
                NoRecordedDevel::new(
                    &payload.source_project,
                    &payload.source_package,
                    &payload.target_project,
                    &payload.target_package,
                )
                .with_source_git_backed(
                    self.obs
                        .package_git_backed_or_unknown(
                            &payload.source_project,
                            &payload.source_package,
                        )
                        .unwrap_or(None),
                ),
            )
        } else if matches!(
            factory_record_check,
            Some(TargetDevelCheck::NoRecordedDevel)
        ) {
            Some(
                NoRecordedDevel::new(
                    &payload.target_project,
                    &payload.target_package,
                    FACTORY_PROJECT,
                    &payload.target_package,
                )
                .with_source_git_backed(
                    self.obs
                        .package_git_backed_or_unknown(
                            &payload.target_project,
                            &payload.target_package,
                        )
                        .unwrap_or(None),
                ),
            )
        } else {
            None
        };
        *self.no_recorded_devel.borrow_mut() = no_recorded_devel.clone();
        // The new-dependency check also runs on the dry-run path:
        // a dry-run plan must refuse a filing the live check would
        // refuse, so the Gitea merge preflight - which runs the
        // forward in dry-run - catches the refusal before the
        // irreversible merge. The live call below stays the last
        // gate before the filing POST, so a live filing refused
        // elsewhere never pays for the spec reads. A dry-run
        // without credentials never reaches this call for a
        // Factory target: the target check above already fails
        // closed without them, live and dry-run alike - and a
        // non-Factory target skips the check before any read -
        // so the spec reads here ride the authenticated route,
        // never the public one.
        if self.dry_run.enabled() {
            self.check_new_factory_dependencies(payload)?;
            self.check_source_validators(payload)?;
        }
        // Computed after the checks, before the dry-run branch: a
        // dry-run plan shows the warnings and a refused filing
        // never warns. The excluded ids are the supersede targets:
        // a refile never warns about the request it supersedes.
        let exclude_ids: Vec<u64> = extra
            .iter()
            .map(|id| validate_request_id(id))
            .collect::<Result<Vec<_>, _>>()?;
        let warnings = self.open_submission_warnings_for(payload, &exclude_ids);
        *self.open_submission_warnings.borrow_mut() = warnings;
        if !self.dry_run.allow(&format!(
            "file submit request for {} to {} (unverified: dry-run does not check the scmsync target, source freshness, or open requests)",
            payload.target_package, payload.target_project
        )) {
            // Dry-run: log exactly what would be filed, in full, so
            // the filing path is exercised end to end without filing.
            // (The `allow` call above already recorded the would-do
            // line in the plan.) The detail lines go through `note`,
            // not `eprintln`, so the plan carries them too.
            self.log_would_be_submit_request(payload);
            match target_check {
                TargetDevelCheck::RecordedDevelMatches => {
                    self.dry_run.note(&format!(
                        "verified {}/{} is the recorded devel project and package of {}/{}",
                        payload.source_project,
                        payload.source_package,
                        payload.target_project,
                        payload.target_package
                    ));
                }
                TargetDevelCheck::NoTargetPackage => {
                    self.dry_run.note(&format!(
                        "{}/{} has no package yet: first submission from {}/{} proceeds",
                        payload.target_project,
                        payload.target_package,
                        payload.source_project,
                        payload.source_package
                    ));
                }
                TargetDevelCheck::NoRecordedDevel => {
                    // Only a Factory target names the missing
                    // record: the plan records the outcome, not
                    // the command — the CLI renders the command
                    // from the recorded coordinates into the
                    // filing output and the plan. Any other target
                    // proceeds with nothing recorded to verify
                    // against, so the plan stays silent on it.
                    if payload.target_project == FACTORY_PROJECT {
                        self.dry_run.note(&format!(
                            "{}/{} records no devel project for {}/{}",
                            payload.target_project,
                            payload.target_package,
                            payload.source_project,
                            payload.source_package
                        ));
                    }
                }
                TargetDevelCheck::SkippedNonDevelSource => {
                    self.dry_run.note(&format!(
                        "target devel verification skipped: {}/{} is a home/branch project, not a devel project",
                        payload.source_project, payload.source_package
                    ));
                }
                TargetDevelCheck::SkippedDryRunWithoutCredentials => {
                    self.dry_run.note(&format!(
                        "target devel verification skipped: no OBS credentials in dry-run; the live filing verifies {}/{} first",
                        payload.target_project, payload.target_package
                    ));
                }
                // Unreachable from the target-meta arm: the
                // non-devel-target skip belongs to the
                // Factory-record arm below.
                TargetDevelCheck::SkippedNonDevelTarget => {}
            }
            match factory_record_check {
                Some(TargetDevelCheck::RecordedDevelMatches) => {
                    self.dry_run.note(&format!(
                        "verified {}/{} is the recorded devel project and package of openSUSE:Factory/{}",
                        payload.target_project,
                        payload.target_package,
                        payload.target_package
                    ));
                }
                Some(TargetDevelCheck::NoTargetPackage) => {
                    self.dry_run.note(&format!(
                        "openSUSE:Factory/{} has no package yet: first submission from {}/{} to {}/{} proceeds",
                        payload.target_package,
                        payload.source_project,
                        payload.source_package,
                        payload.target_project,
                        payload.target_package
                    ));
                }
                Some(TargetDevelCheck::NoRecordedDevel) => {
                    self.dry_run.note(&format!(
                        "openSUSE:Factory/{} records no devel project for {}/{}",
                        payload.target_package, payload.target_project, payload.target_package
                    ));
                }
                Some(TargetDevelCheck::SkippedNonDevelTarget) => {
                    self.dry_run.note(&format!(
                        "Factory devel verification skipped: {}/{} is not a devel project",
                        payload.target_project, payload.target_package
                    ));
                }
                Some(TargetDevelCheck::SkippedNonDevelSource)
                | Some(TargetDevelCheck::SkippedDryRunWithoutCredentials)
                | None => {}
            }
            for note in dry_run_supersede {
                self.dry_run.note(note);
            }
            for warning in self.open_submission_warnings.borrow().iter() {
                self.dry_run
                    .note(&format!("warning: {}", warning.describe()));
            }
            // The findings and the rules that never ran render on
            // the plan together, from the one report: a dry-run
            // plan never hides a skip the live filing would report.
            let report = self.validator_report.borrow();
            for finding in report.findings.iter() {
                self.dry_run.note(&finding.render());
            }
            for skipped in report.skipped.iter() {
                self.dry_run.note(skipped);
            }
            // The link status rides the plan with the report: a
            // dry-run plan never hides that the source links
            // elsewhere or its link is broken.
            if let Some(status) = self.source_link_status() {
                self.dry_run.note(&status.describe());
            }
            return Ok(None);
        }
        // Live-only, after the dry-run branch: see
        // [`check_scmsync_target`].
        self.check_scmsync_target(payload)?;
        // A git-backed source must be current before anything
        // files: the OBS side must carry the git head, or the
        // filing would submit a stale source. The check runs here,
        // on the live path only -- after the dry-run branch, so a
        // dry-run plan still prints "would file" for a filing the
        // live check would refuse -- where both clients are
        // available. The target check already ran above, on both
        // paths.
        let freshness = self.check_source_freshness(payload)?;
        for old_id in extra {
            self.validate_refile_old_id(payload, old_id)?;
        }
        // The shared filing path always supersedes the filer's own
        // open requests for the hop: collect them so the create
        // below supersedes them. A refuse-any leaf never reaches
        // this method — it refuses before filing, with its own check.
        let open = self.obs.open_own_target_request_ids_for_target(
            hop_source.0,
            hop_source.1,
            &payload.target_project,
            &payload.target_package,
        )?;
        let mut supersede: Vec<String> = extra.to_vec();
        for id in open {
            if !supersede.contains(&id) {
                supersede.push(id);
            }
        }
        if supersede.is_empty() {
            self.debug.emit(&format!(
                "decision: no open submit request targets {}; filing",
                payload.target_package
            ));
        } else {
            self.debug.emit(&format!(
                "decision: filing for {}; superseding open submit request(s) {} with the new request",
                payload.target_package,
                supersede.join(", ")
            ));
        }
        // A version bump can introduce a new mandatory dep that is
        // not in Factory yet: refuse the filing until the dep lands
        // (or the filer names it allowed), so the submit never
        // commits to an update Factory cannot install. The last
        // gate before the filing POST, after every other refusal:
        // a filing refused elsewhere never pays for the spec reads.
        // Factory targets only — a filing elsewhere is never
        // refused for a dep correctly absent from Factory. The
        // dry-run path runs the same check before the dry-run
        // branch, so a dry-run plan refuses instead of printing
        // "would file" - this live call stays the last gate.
        self.check_new_factory_dependencies(payload)?;
        self.check_source_validators(payload)?;
        let (id, filer) = self.obs.create_request(payload)?;
        // The post-create sweep, the Submit/Forward row of the dedup
        // policy table ([`dedup_policy_for`]): the pre-create read
        // and the create are not atomic — a concurrent filing for
        // the same hop can land between them, and the server runs no
        // cross-request duplicate check for submits, so both filings
        // would stay open. Re-read the open submit requests for the
        // hop once, with their creators, and supersede any own one
        // the pre-create read did not see — only an older one, so
        // the newer filing wins. A foreign one found here is
        // reported, not silently left standing next to the new
        // filing. A sweep read failure does not strand the queued
        // supersedes: they still run, and the error names the new
        // request and says how to converge.
        let mut foreign: Vec<String> = Vec::new();
        if policy.sweep {
            let target = Self::submit_hop_target(payload);
            self.sweep_after_create(
                &target,
                &id,
                &filer,
                &mut supersede,
                &mut foreign,
                None,
                &SweepReport {
                    kind: "submit request",
                    open_noun: "submit requests",
                    advice: "re-run the filing and the pre-create check supersedes the older open submit request",
                    action_type: "submit",
                },
            )?;
        }
        let superseded = self.supersede_all(&supersede, &id, "submit request")?;
        // A foreign request is re-verified still open at report
        // time: one that closed between the sweep's read and now is
        // not reported as a duplicate standing next to the new filing.
        let foreign = self.foreign_still_open(&foreign);
        if !foreign.is_empty() {
            // The report reads the row's foreign arm
            // ([`dedup_policy_for`]): Name files over the duplicate
            // and names it after filing; Refuse refused it before
            // filing, so one found here landed between the
            // pre-create check and the create. Either way the filing
            // stands, so the error names the filed id first, in the
            // stable `filed <kind> <id>:` form — and it is not
            // InvalidInput: the filing did not fail, so a retrying
            // caller must not file again.
            let detail = match policy.foreign {
                ForeignDedup::Name => format!(
                    "duplicates foreign open submit request(s) {} for the same hop; the duplicate stands — decline the new request or coordinate with the other filer",
                    foreign.join(", ")
                ),
                ForeignDedup::Refuse => format!(
                    "foreign open submit request(s) {} for the same hop landed after the pre-create check; the duplicate stands — decline the new request or coordinate with the other filer",
                    foreign.join(", ")
                ),
            };
            return Err(GeectlError::new(
                ErrorKind::FiledForeignDuplicate,
                format!("filed submit request {id}: {detail}"),
            ));
        }
        Ok(Some(FiledRequest {
            id,
            superseded,
            no_recorded_devel,
            freshness,
        }))
    }

    /// Verify the source is current before filing from a git-backed
    /// package: the OBS side must carry the git head, or the filing
    /// would submit a stale source. The source package meta decides
    /// git-backed-ness: no `<scmsync>` means an OBS-native source
    /// and the check passes after that one read. With one, the
    /// expected head comes from the SCM side
    /// ([`ScmHead::expected_head_for_scmsync`]) and the OBS side
    /// from the source `_scmsync.obsinfo` `commit:` — the same
    /// comparison the commit path polls on, read here once instead
    /// of polled. A mismatch, a missing obsinfo, or an obsinfo with
    /// no `commit:` refuses the filing with the rule named, both
    /// SHAs, and the remedy (wait for the git→OBS sync and retry).
    /// The meta and obsinfo reads are the authenticated ones: the
    /// public endpoint answers 404 for a package that exists but is
    /// hidden. Trusting that 404 on the meta read as "no scmsync"
    /// would file a git-backed source unverified, and trusting it
    /// on the obsinfo read as "not synced" would refuse a
    /// hidden-but-current source — the same hidden-404 trap the
    /// target check's authenticated meta read closes.
    ///
    /// The check runs on the live path only: dry-run reads nothing,
    /// so a dry-run plan prints "would file" for a filing the live
    /// check would refuse. The expected head resolves lazily, only
    /// after the source is found git-backed (meta `<scmsync>` or `_scmsync.obsinfo` fallback): an explicit reader
    /// wired in ([`SrFiling::with_scm_head`]) is used as-is, otherwise
    /// the resolver wired in ([`SrFiling::with_scm_head_resolver`])
    /// resolves it. A
    /// malformed `gitea_url`/instance config therefore fails only a
    /// git-backed filing, never an OBS-native one. Without any reader
    /// wired in the check is off before any read — the meta read only
    /// decides whether a wired reader resolves — and the filing
    /// proceeds exactly as before, like `refuse_when_remote_ahead`
    /// skipping a checkout with no upstream: the comparison cannot
    /// be made, so it is not made. The outcome — checked, not
    /// git-backed, or skipped for want of a client or a token —
    /// rides into the filing result, so a skip is visible there,
    /// not only on the debug channel.
    fn check_source_freshness(&self, payload: &SrPayload) -> Result<FreshnessOutcome, GeectlError> {
        let source = format!("{}/{}", payload.source_project, payload.source_package);
        let target = format!("{}/{}", payload.target_project, payload.target_package);
        // Without a reader to resolve — neither an explicit reader
        // nor a resolver to resolve the head from — the check is off
        // before any read: the meta read only decides whether a wired
        // reader resolves, so with nothing wired there is nothing to
        // decide, and a filing without a reader reads nothing extra.
        if self.scm_head.is_none() && self.scm_head_resolver.is_none() {
            self.debug.emit(&format!(
                "decision: no SCM head reader wired into the filing path; skipping the freshness check for {source}"
            ));
            return Ok(FreshnessOutcome::SkippedNoClient);
        }
        let meta = self
            .obs
            .package_meta_authenticated(&payload.source_project, &payload.source_package)?;
        let Some((scmsync, obsinfo_body)) = self.obs.package_scmsync_with_obsinfo(
            meta.scmsync,
            &payload.source_project,
            &payload.source_package,
        )?
        else {
            return Ok(FreshnessOutcome::NotGitBacked);
        };
        // The source is git-backed: only now does the expected head
        // resolve. An explicit reader wins; otherwise the wired
        // resolver resolves it, so a malformed `gitea_url`/instance
        // config fails here — a filing that needs the SCM side — and
        // never an OBS-native filing. A resolver that resolves to no
        // head is not an error: the check is off and the skip is
        // recorded on the debug channel.
        // The early return above is the guard: fail here in debug if a future wiring mode forgets both readers.
        debug_assert!(
            self.scm_head.is_some() || self.scm_head_resolver.is_some(),
            "no SCM head reader wired in"
        );
        let expected = match (self.scm_head, self.scm_head_resolver) {
            (Some(head), _) => head.expected_head_for_scmsync(&scmsync)?,
            (None, Some(resolver)) => match resolver(&scmsync)? {
                Some(head) => head,
                None => return Ok(FreshnessOutcome::SkippedNoToken),
            },
            // Unreachable: the early return above already skipped
            // the check when neither reader is wired in, so the
            // match only runs with at least one of the two.
            (None, None) => unreachable!("no SCM head reader wired in"),
        };
        // The obsinfo body the fallback already read is reused:
        // a git-backed source whose meta carries no `<scmsync>`
        // costs one obsinfo read for the whole filing, not two.
        let obsinfo = match obsinfo_body {
            Some(body) => body,
            None => match self.obs.authed_cat(
                &payload.source_project,
                &payload.source_package,
                "_scmsync.obsinfo",
            ) {
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing to submit {source} to {target}: the OBS side has no _scmsync.obsinfo yet — the git→OBS sync has not landed the source; wait for the sync and retry"
                    ),
                ));
                }
                Err(err) => return Err(err),
                Ok(body) => body,
            },
        };
        match parse_obsinfo_commit(&obsinfo) {
            Some(synced) if synced == expected => Ok(FreshnessOutcome::Checked),
            Some(synced) => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to submit {source} to {target}: the OBS side has not synced the git head yet (OBS _scmsync.obsinfo commit {synced}, git head {expected}); wait for the git→OBS sync and retry"
                ),
            )),
            None => Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to submit {source} to {target}: the OBS side _scmsync.obsinfo carries no commit — the git→OBS sync has not landed the source; wait for the sync and retry"
                ),
            )),
        }
    }

    /// Verify the target: the source must be the recorded
    /// devel project and package of the target package, as the
    /// target package meta records them. The read is the
    /// authenticated package-meta read of that one package — no
    /// project listing — so a wrong target is refused without
    /// downloading a full project list: the public endpoint
    /// answers 404 for a target that exists but is hidden, and a
    /// caller that trusted that 404 as "no record yet" would file
    /// without verifying the recorded devel — exactly what this
    /// rule exists to prevent. A 404 on the authenticated read
    /// probes the target project: an unknown project refuses with
    /// the target named, a present project means the package
    /// really is missing for this caller, so the first submission
    /// proceeds. A recorded devel that names another project or
    /// package refuses the filing with the rule named. No devel
    /// at all allows the filing instead: with nothing recorded
    /// there is nothing to contradict the source, so the submit
    /// proceeds — a Factory target names the change-devel command
    /// that records the source as the devel, any other target
    /// proceeds with nothing to record. For a Factory target the
    /// git index answers when the meta records no devel: a
    /// git-backed devel package carries no `<devel>` in its meta,
    /// only a line in the file. A home/branch source proposes no
    /// devel — the command names a placeholder and leaves the
    /// choice to the submitter.
    ///
    /// The check is scoped: a Factory target is always verified,
    /// and so is any other target filed from a devel project — but
    /// a home/branch source filing to a non-Factory target is
    /// never the recorded devel, so the check is skipped and the
    /// filing proceeds, with the skip recorded in the dry-run
    /// plan. The check runs on the filing path, live and dry-run
    /// alike: a dry-run plan never prints "would file" for a
    /// submission the check refuses, and the plan records the
    /// check outcome. Without OBS credentials the check fails
    /// closed with a MissingCredentials before any request — except a
    /// non-Factory dry-run, which plans with a note instead: the
    /// read is only meaningful authenticated, and an anonymous
    /// 404 reads as "no record yet".
    /// Read one package meta and compare its recorded devel against
    /// the expected coordinates: the match / mismatch / no-record
    /// arms both devel-record checks share. `missing_package` runs
    /// when the meta read 404s: the target check probes the project
    /// (a typo'd target project must fail fast), the Factory check
    /// reads the missing package as a first submission. A missing
    /// record falls back to the git index when the check consults
    /// it: a git-backed devel package carries no `<devel>` in its
    /// meta, only a line in the file.
    fn verify_recorded_devel(
        &self,
        check: RecordedDevelCheck<'_>,
        missing_package: impl FnOnce() -> Result<TargetDevelCheck, GeectlError>,
    ) -> Result<TargetDevelCheck, GeectlError> {
        let record_owner = format!("{}/{}", check.meta_project, check.meta_package);
        match self
            .obs
            .package_meta_authenticated(check.meta_project, check.meta_package)
        {
            Err(err) if err.kind() == ErrorKind::NotFound => missing_package(),
            Err(err) => Err(err),
            Ok(meta) => match meta.devel {
                Some((recorded_project, recorded_package))
                    if recorded_project == check.expected_project
                        && recorded_package == check.expected_package =>
                {
                    Ok(TargetDevelCheck::RecordedDevelMatches)
                }
                Some((recorded_project, recorded_package)) => Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing to submit {} to {}: {record_owner} records devel {recorded_project}/{recorded_package}, not {}",
                        check.source, check.mismatch_target, check.expected_desc
                    ),
                )
                .with_remediation_opt(check.meta_mismatch_remediation)),
                None => {
                    // No devel in the meta: the git index answers
                    // instead, when the check consults it — a
                    // git-backed devel package carries no `<devel>`
                    // in its meta, only a line in the file.
                    if !check.consult_git_index {
                        return Ok(TargetDevelCheck::NoRecordedDevel);
                    }
                    match self.obs.devel_packages_lookup(check.meta_package)? {
                        Some((recorded_project, recorded_package))
                            if recorded_project == check.expected_project
                                && recorded_package == check.expected_package =>
                        {
                            Ok(TargetDevelCheck::RecordedDevelMatches)
                        }
                        Some((recorded_project, recorded_package)) => Err(GeectlError::new(
                            ErrorKind::InvalidInput,
                            format!(
                                "refusing to submit {} to {}: {record_owner} records devel {recorded_project}/{recorded_package} in pkgs/_meta/devel_packages, not {}",
                                check.source, check.target, check.expected_desc
                            ),
                        )
                        .with_remediation(git_devel_remediation(
                            &NoRecordedDevel::new(
                                check.expected_project,
                                check.expected_package,
                                check.meta_project,
                                check.meta_package,
                            ),
                        ))),
                        None => Ok(TargetDevelCheck::NoRecordedDevel),
                    }
                }
            },
        }
    }

    fn check_target(&self, payload: &SrPayload) -> Result<TargetDevelCheck, GeectlError> {
        let is_factory = payload.target_project == FACTORY_PROJECT;
        // A home/branch source is not a devel project: it can never
        // equal a recorded devel, so for a non-Factory target the
        // check is skipped — a branch submission to its devel, a
        // Leap or Backports target, or a staging project files as
        // before. A Factory target keeps the exact-match rule: the
        // recorded devel is what authorizes a Factory submission.
        if !is_factory
            && (payload.source_project.starts_with("home:")
                || payload.source_project.starts_with("branches:"))
        {
            return Ok(TargetDevelCheck::SkippedNonDevelSource);
        }
        // A target that can never be a devel project — a
        // staging, Leap, Backports, home, branch, or
        // maintenance target — carries no record that can
        // authorize or block the filing, so the check is
        // skipped, like the Factory-record check skips it.
        // Refusing on the record would name a change-devel
        // command that records a non-devel project as the
        // devel.
        if !is_plausible_devel_target(&payload.target_project) {
            return Ok(TargetDevelCheck::SkippedNonDevelTarget);
        }
        if !self.obs.has_auth() {
            // A Factory filing fails closed without credentials,
            // live and dry-run alike; so does a live non-Factory
            // filing, which could not file without them anyway. A
            // non-Factory dry-run plans without credentials
            // instead: the check is skipped and the plan records
            // the skip.
            if !is_factory && self.dry_run.enabled() {
                return Ok(TargetDevelCheck::SkippedDryRunWithoutCredentials);
            }
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                "verifying the target devel record requires OBS credentials (GEECTL_OBS_APIKEY[_FILE] or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE])",
            ));
        }
        let source = format!("{}/{}", payload.source_project, payload.source_package);
        let target = format!("{}/{}", payload.target_project, payload.target_package);
        self.verify_recorded_devel(
            RecordedDevelCheck {
                meta_project: &payload.target_project,
                meta_package: &payload.target_package,
                expected_project: &payload.source_project,
                expected_package: &payload.source_package,
                source: &source,
                target: &target,
                mismatch_target: &payload.target_project,
                expected_desc: &source,
                meta_mismatch_remediation: None,
                consult_git_index: is_factory,
            },
            || {
                // A 404 on the authenticated read means the package
                // is missing — or the project is. A typo'd target
                // project must fail fast instead of proceeding to
                // search+POST, so probe the project: a missing
                // project refuses with the target named, a present
                // one means the package really is missing and the
                // first submission proceeds.
                match self.obs.project_meta_authenticated(&payload.target_project) {
                    Ok(_) => Ok(TargetDevelCheck::NoTargetPackage),
                    Err(probe) if probe.kind() == ErrorKind::NotFound => Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "refusing to submit {source} to {}: target project {} does not exist",
                            payload.target_project, payload.target_project
                        ),
                    )),
                    Err(probe) => Err(probe),
                }
            },
        )
    }

    /// Verify a non-Factory target against the Factory record:
    /// the Factory package must record the target as its devel
    /// project and package when it records one — the same
    /// devel-record check the target-meta arm carries, with the
    /// Factory record in place of the target's own. A recorded
    /// devel naming another project or package refuses the filing
    /// with the rule named, and the remediation names the
    /// change-devel command that records the target as the devel.
    /// No devel at all allows the filing instead: with nothing
    /// recorded there is nothing to contradict the target, and
    /// the change-devel coordinates are recorded for the caller.
    /// The git index answers when the meta records no devel: a
    /// git-backed devel package carries no `<devel>` in its meta,
    /// only a line in the file.
    /// The check runs only for targets that could be a devel
    /// project: a home or branch project, a staging project, or
    /// a release or maintenance project can never be a devel, so
    /// the Factory record cannot name it — the check is skipped
    /// and the filing proceeds without it. The read is the
    /// authenticated package-meta read, for the same hidden-404
    /// reason as the target-meta check. A 404 on the
    /// authenticated read means the package really is missing
    /// for this caller, so the first submission to the target
    /// proceeds. Without credentials the check fails closed in
    /// live mode and is skipped in dry-run, like the
    /// target-meta check.
    fn check_factory_record(&self, payload: &SrPayload) -> Result<TargetDevelCheck, GeectlError> {
        if !is_plausible_devel_target(&payload.target_project) {
            return Ok(TargetDevelCheck::SkippedNonDevelTarget);
        }
        if !self.obs.has_auth() {
            if self.dry_run.enabled() {
                return Ok(TargetDevelCheck::SkippedDryRunWithoutCredentials);
            }
            return Err(GeectlError::new(
                ErrorKind::MissingCredentials,
                "verifying the devel record requires OBS credentials (GEECTL_OBS_APIKEY[_FILE] or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE])",
            ));
        }
        let source = format!("{}/{}", payload.source_project, payload.source_package);
        let target = format!("{}/{}", payload.target_project, payload.target_package);
        self.verify_recorded_devel(
            RecordedDevelCheck {
                meta_project: FACTORY_PROJECT,
                meta_package: &payload.target_package,
                expected_project: &payload.target_project,
                expected_package: &payload.target_package,
                source: &source,
                target: &target,
                mismatch_target: &target,
                expected_desc: &target,
                meta_mismatch_remediation: Some(change_devel_remediation(
                    &NoRecordedDevel::new(
                        &payload.target_project,
                        &payload.target_package,
                        FACTORY_PROJECT,
                        &payload.target_package,
                    ),
                    "change the devel project:",
                )),
                consult_git_index: true,
            },
            || Ok(TargetDevelCheck::NoTargetPackage),
        )
    }

    /// Refuse a filing whose target project is scmsync-fed: the
    /// target project meta carries `<scmsync>`, so the project
    /// syncs from git and takes no submit requests — the server
    /// refuses the filing upstream. The refusal names the target
    /// project and its scmsync URL. The meta is read
    /// authenticated: the public route strips `<scmsync>`, so a
    /// public read would never see it. A blank scmsync value
    /// counts as none, like the branch-side rule. The check
    /// runs on the live path only, after the dry-run branch, so a
    /// dry-run plan still prints "would file" for a filing the
    /// live check would refuse, like the freshness check. With no
    /// credentials configured the check is off: a live filing
    /// always carries credentials, so the guard always runs live.
    /// A meta
    /// read that fails proceeds: the filing POST produces the
    /// authoritative error, and an unreadable target must never
    /// block a filing the server would accept. A 404 — a missing
    /// target, a hidden project — proceeds silently; any other
    /// failure is logged on the debug channel first, so a
    /// transport failure is visible instead of swallowed.
    fn check_scmsync_target(&self, payload: &SrPayload) -> Result<(), GeectlError> {
        if !self.obs.has_auth() {
            return Ok(());
        }
        let scmsync = match self.obs.project_meta_authenticated(&payload.target_project) {
            Ok(meta) => meta.scmsync,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                self.debug.emit(&format!(
                    "decision: proceeding without the scmsync guard for {}: the target meta read failed: {err}",
                    payload.target_project
                ));
                return Ok(());
            }
        };
        match scmsync.as_deref().map(str::trim) {
            Some(url) if !url.is_empty() => Err(GeectlError::new(
                ErrorKind::ScmsyncFedTarget,
                format!(
                    "refusing to file a submit request to {}: the target project is scmsync-fed (syncs from {url}) and takes no submit requests; file against the git source instead",
                    payload.target_project
                ),
            )),
            _ => Ok(()),
        }
    }

    /// Refuse a filing to openSUSE:Factory whose source spec adds
    /// a hard dependency (`Requires:`, any qualifier) the target
    /// spec does not carry and Factory does not hold as a package:
    /// a version bump that introduces a new mandatory dep must not
    /// commit to an update Factory cannot install. The check runs
    /// only on Factory targets — refusal is keyed to Factory
    /// absence, so a filing to any other target (a Leap or
    /// backports target, or a devel project feeding one) is never
    /// refused for a dep correctly absent from Factory; the
    /// devel -> Factory hop and the accept-forward to Factory are
    /// where the absence actually blocks. The OBS search index
    /// carries no provides, so presence is package existence in
    /// Factory — a dep satisfiable only as a virtual provide (no
    /// same-named Factory package) is refused with the flag that
    /// allows it by name. Deps the submitted package itself
    /// provides (its own name, its subpackages) are exempt: a new
    /// subpackage is not in Factory until this submission lands.
    /// Capability, file and boolean deps (`pkgconfig(foo)`,
    /// `/usr/bin/foo`, `(foo or bar)`, a bare soname `libfoo.so.1`)
    /// name no package and are skipped, as are macro names that do
    /// not resolve. A source with no spec skips the check — there
    /// is nothing to diff — and a missing target package reads as
    /// no target deps, so a first submission checks every hard dep.
    /// The check runs on the dry-run path too, before the plan
    /// prints - a dry-run plan refuses a filing the live check
    /// would refuse - and live as the last gate before the
    /// filing POST: see the call sites in
    /// [`SrFiling::file_with_supersede`].
    fn check_new_factory_dependencies(&self, payload: &SrPayload) -> Result<(), GeectlError> {
        if payload.target_project != FACTORY_PROJECT {
            self.debug.emit(&format!(
                "decision: skipping the new-dependency check: {} is not openSUSE:Factory",
                payload.target_project
            ));
            return Ok(());
        }
        let source = format!("{}/{}", payload.source_project, payload.source_package);
        let target = format!("{}/{}", payload.target_project, payload.target_package);
        let Some(source_spec) =
            self.spec_requires(&payload.source_project, &payload.source_package)?
        else {
            self.debug.emit(&format!(
                "decision: no spec file in {source}; skipping the new-dependency check"
            ));
            return Ok(());
        };
        let target_spec = self
            .spec_requires(&payload.target_project, &payload.target_package)?
            .unwrap_or_default();
        let new = new_hard_dep_names(&source_spec, &target_spec);
        if new.is_empty() {
            self.debug.emit(&format!(
                "decision: no new hard dependency in {source} against {target}"
            ));
            return Ok(());
        }
        let mut missing: Vec<NewHardDep> = Vec::new();
        for dep in &new {
            let name = &dep.name;
            // The allow-list is filtered before probing: an
            // explicitly allowed dep costs no Factory read, and a
            // transient error on it cannot fail the filing.
            if self
                .allowed_missing_factory_deps
                .iter()
                .any(|allowed| allowed == name)
            {
                self.debug.emit(&format!(
                    "decision: skipping new hard dependency {name}: explicitly allowed to be missing from Factory"
                ));
                continue;
            }
            // A name that cannot be a package name is skipped,
            // not refused: it can never be a Factory package, so
            // refusing could never catch a real missing package.
            // Refusing would only false-positive on parser
            // leftovers, with a misleading "file it first" for a
            // name that cannot be filed. The skip is recorded on
            // the debug channel.
            if !valid_obs_name(name) {
                self.debug.emit(&format!(
                    "decision: skipping new hard dependency {name}: not a package name"
                ));
                continue;
            }
            match self.obs.package_meta_authenticated(FACTORY_PROJECT, name) {
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => missing.push(dep.clone()),
                Err(err) => return Err(err),
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        let (noun, verb, pronoun) = if missing.len() == 1 {
            ("dependency", "is", "it")
        } else {
            ("dependencies", "are", "them")
        };
        let names = missing
            .iter()
            .map(|dep| {
                if dep.guarded {
                    format!("`{}` (inside a `%if` block)", dep.name)
                } else {
                    format!("`{}`", dep.name)
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        let allowed = missing
            .iter()
            .map(|dep| format!("--allow-missing-factory-dep {}", dep.name))
            .collect::<Vec<_>>()
            .join(" ");
        // A guarded dep is refused like any other, but the refusal
        // says so: the condition is not evaluated (see
        // [`parse_spec`]), so a dep that does not apply to Factory
        // is allowed with its flag, never silently passed.
        let conditional_note = if missing.iter().any(|dep| dep.guarded) {
            "; a dep inside a `%if` block is checked as if the condition held — conditions are not evaluated, so a dep that does not apply to Factory is allowed with its --allow-missing-factory-dep flag"
        } else {
            ""
        };
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!(
                "refusing to submit {source} to {target}: new hard {noun} {names} {verb} not in openSUSE:Factory — file the {noun} first, or allow {pronoun} with {allowed}{conditional_note}"
            ),
        ))
    }

    /// Run the source-vs-base validators over the filing: the
    /// source package's files against the target package's. The
    /// registry is mandatory — the filing is built with one, so
    /// no filing site can forget it and silently skip every
    /// source-vs-base check, the version downgrade guard included.
    /// A missing source skips the check — there is
    /// nothing to compare — and a missing target is a first
    /// submission, so the base is `None` and the validators see
    /// only the source. An error finding refuses the filing; a
    /// warning finding is recorded on the filing for the caller
    /// to render. Any other read failure propagates: a failed
    /// read must not silently skip the check. A non-Factory
    /// dry-run without credentials plans without verifying, like
    /// `check_target`: the check needs a read, and the skip is
    /// recorded on the filing. Every skip is recorded on the
    /// filing, never just logged — a clean pass never hides a
    /// check that never ran. The report is cleared up front,
    /// findings and skips together, so a reused filing never
    /// reports a previous filing's outcome. A linked package reads its
    /// expanded file set: the plain listing shows only the link
    /// delta, so the spec and tarball the package builds from
    /// live in the link target — the old guard read the expanded
    /// listing for the same reason. A package without a link
    /// reads the plain routes, which carry the same files.
    fn check_source_validators(&self, payload: &SrPayload) -> Result<(), GeectlError> {
        // Clear first, the whole report at once: every early
        // return below leaves the one report holding this filing's
        // outcome, never a previous one's — file/forward/refile
        // all take &self, so a reused filing would otherwise
        // report the last filing's findings beside the new
        // filing's skips.
        *self.validator_report.borrow_mut() = ValidatorReport::empty();
        *self.link_status.borrow_mut() = None;
        let registry = &self.validators;
        let source = format!("{}/{}", payload.source_project, payload.source_package);
        let target = format!("{}/{}", payload.target_project, payload.target_package);
        if payload.target_project != FACTORY_PROJECT
            && !self.obs.has_auth()
            && self.dry_run.enabled()
        {
            // The skip is recorded, not just logged: a dry-run plan
            // that would-file with empty findings while the live
            // filing with credentials may warn or refuse is a silent
            // dry-run/live divergence. The filing carries the skip,
            // and the dry-run branch renders it on the plan — the
            // same shape as the target-devel skip.
            self.debug.emit(
                "decision: no OBS credentials in dry-run; skipping the source-vs-base validator check",
            );
            *self.validator_report.borrow_mut() = ValidatorReport::new(
                Vec::new(),
                vec![
                    "skipped: source-vs-base validators: no OBS credentials in dry-run".to_string(),
                ],
            );
            return Ok(());
        }
        // A missing package is no source to compare, and a missing
        // target is a first submission with no base: both skip, and
        // the skip is recorded on the filing — a clean pass never
        // hides a check that never ran. Any other read failure
        // propagates — the filing's own reads would fail on a real
        // outage too, and a comparison that cannot run must not
        // silently pass.
        let source_listing =
            match self.spec_listing(&payload.source_project, &payload.source_package) {
                Ok(listing) => listing,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    self.debug.emit(&format!(
                        "decision: no package {source}; skipping the source-vs-base validator check"
                    ));
                    *self.validator_report.borrow_mut() = ValidatorReport::new(
                        Vec::new(),
                        vec![format!(
                            "skipped: source-vs-base validators: no package {source}"
                        )],
                    );
                    return Ok(());
                }
                Err(err) => return Err(err),
            };
        // The link status rides the plain listing: the `<linkinfo>`
        // names the target the source links to, and the expansion
        // error says whether that link resolves — computed here,
        // before the expanded read, so a source with no `.spec`
        // still reports it and a skipped check leaves it `None`.
        *self.link_status.borrow_mut() = Some(
            match (&source_listing.linkinfo, &source_listing.link_error) {
                (Some((project, package)), None)
                    if project == &payload.target_project && package == &payload.target_package =>
                {
                    SourceLinkStatus::LinksToTarget
                }
                (Some((project, package)), None) => SourceLinkStatus::LinksElsewhere {
                    project: project.clone(),
                    package: package.clone(),
                },
                (_, Some(error)) => SourceLinkStatus::LinkBroken {
                    error: Some(error.clone()),
                },
                (None, None)
                    if source_listing
                        .entries
                        .iter()
                        .any(|entry| entry.name == "_link") =>
                {
                    SourceLinkStatus::LinkBroken { error: None }
                }
                (None, None) => SourceLinkStatus::NoLink,
            },
        );
        let (source_listing, source_expanded) = self.listing_for_validators(
            &payload.source_project,
            &payload.source_package,
            source_listing,
        )?;
        let source_view = self.package_files(
            &payload.source_project,
            &payload.source_package,
            &source_listing,
            source_expanded,
        )?;
        if !source_view.has_spec() {
            self.debug.emit(&format!(
                "decision: no .spec file in {source}; skipping the source-vs-base validator check"
            ));
            *self.validator_report.borrow_mut() = ValidatorReport::new(
                Vec::new(),
                vec![format!(
                    "skipped: source-vs-base validators: no .spec file in {source}"
                )],
            );
            return Ok(());
        }
        let target_view = match self.spec_listing(&payload.target_project, &payload.target_package)
        {
            Ok(listing) => {
                let (listing, expanded) = self.listing_for_validators(
                    &payload.target_project,
                    &payload.target_package,
                    listing,
                )?;
                Some(self.package_files(
                    &payload.target_project,
                    &payload.target_package,
                    &listing,
                    expanded,
                )?)
            }
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => return Err(err),
        };
        // The URL validator downloads through a constructed
        // local-build vertical, with the committed md5s and file
        // names from the listing the view already read (expanded
        // when linked). The vertical is constructed only once a
        // pure scan confirms a download is still pending — a
        // broken config must not fail the whole filing when the
        // scan would need no download, masking registry errors
        // that must refuse first; when a download is pending and
        // the construction fails, the failure becomes a
        // source-url-mechanism finding on the run instead. When
        // podman is absent the downloads cannot run, so the ctx
        // carries no downloader and the validator reports
        // `skipped` instead of failing the mechanism; the
        // two-stage rule (§5) refuses registry errors first,
        // otherwise a missing podman. A package with no pending
        // download never constructs a vertical or probes podman.
        let md5s: HashMap<String, String> = source_listing
            .entries
            .iter()
            .filter_map(|entry| {
                entry
                    .md5
                    .as_ref()
                    .map(|md5| (entry.name.clone(), md5.clone()))
            })
            .collect();
        let names: HashSet<String> = source_listing
            .entries
            .iter()
            .map(|entry| entry.name.clone())
            .collect();
        let committed = ListingCommitted::new(&md5s, &names);
        let has_pending_downloads = has_pending_url_downloads(&source_view, &committed);
        let (downloader_vertical, construction_error) = if has_pending_downloads {
            match local_build_for_check(&self.debug, self.obs) {
                Ok(vertical) => (Some(vertical), None),
                Err(err) => (None, Some(err)),
            }
        } else {
            (None, None)
        };
        let podman_available = downloader_vertical
            .as_ref()
            .map(|vertical| vertical.podman_available())
            .unwrap_or(true);
        let downloader: Option<&(dyn UrlDownloader + Send + Sync)> = match &downloader_vertical {
            Some(vertical) if podman_available => Some(vertical),
            _ => None,
        };
        let ctx = ValidationCtx {
            target_kind: Some(target_kind_for(&payload.target_project)),
            downloader,
            committed: Some(&committed),
        };
        let (mut errors, warnings) =
            partition_findings(registry.run(&source_view, target_view.as_ref(), ctx));
        if let Some(err) = construction_error {
            errors.push(Finding::error(
                "source-url-mechanism",
                format!("source-url check failed: {err}"),
            ));
        }
        if !errors.is_empty() {
            let message = format!(
                "refusing to submit {source} to {target}: {}",
                errors
                    .iter()
                    .map(|finding| flatten_one_line(&finding.render()))
                    .collect::<Vec<_>>()
                    .join("; ")
            );
            // The refusal carries its findings on the report too:
            // a caller that needs the refusing rule matches on the
            // typed findings, never on the rendered error string —
            // the string is the human reading, the report is the
            // machine one. The warnings ride along: the report
            // holds the whole run, not only the refusing half.
            let mut findings = errors;
            findings.extend(warnings);
            *self.validator_report.borrow_mut() = ValidatorReport::new(
                findings,
                registry.skipped(&source_view, target_view.as_ref(), ctx),
            );
            return Err(GeectlError::new(ErrorKind::InvalidInput, message));
        }
        if refuse_for_missing_podman(&errors, has_pending_downloads, podman_available) {
            // The refusal carries its findings on the report too,
            // like the error refusal above: the report holds the
            // whole run, not only the refusing half.
            let mut findings = errors;
            findings.extend(warnings);
            *self.validator_report.borrow_mut() = ValidatorReport::new(
                findings,
                registry.skipped(&source_view, target_view.as_ref(), ctx),
            );
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                format!(
                    "refusing to submit {source} to {target}: podman is required to verify URL Source: entries but was not found",
                ),
            ));
        }
        *self.validator_report.borrow_mut() = ValidatorReport::new(
            warnings,
            registry.skipped(&source_view, target_view.as_ref(), ctx),
        );
        Ok(())
    }

    /// The effective package of a package: the resolved view over
    /// every entry in the listing. Content rides only for `.spec`
    /// and `.changes` files — matched case-insensitively, like the
    /// reads that decode them, so a `FOO.SPEC`-only package is
    /// read, not skipped — read on the route the credentials
    /// allow, expanded when the listing is one; every other file
    /// maps to `""` — present by name only, which is all the
    /// file-reference checks need, and a source tarball is never
    /// read over the API. A listed file that cannot be read fails
    /// the check — a file that disappears between listing and read
    /// must not silently skip it.
    fn package_files(
        &self,
        project: &str,
        package: &str,
        listing: &DirectoryListing,
        expanded: bool,
    ) -> Result<EffectivePackage, GeectlError> {
        let mut names: Vec<&str> = listing
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect();
        names.sort_unstable();
        let mut files = Vec::new();
        for name in names {
            let text = if has_suffix_ci(name, ".spec") || has_suffix_ci(name, ".changes") {
                if expanded {
                    self.spec_text_expanded(project, package, name)?
                } else {
                    self.spec_text(project, package, name)?
                }
            } else {
                String::new()
            };
            files.push((name.to_string(), text));
        }
        Ok(EffectivePackage::new(files))
    }

    /// The hard deps (`Requires:`, any qualifier) of a package's
    /// spec: `None` when the package has no spec file — or no
    /// package at all. A package shipping several specs has
    /// their facts unioned (see [`SpecInfo::merge`]): the first
    /// readable spec's `Name:` stands, and every spec's
    /// `Requires:` is checked — a dep carried only by a second
    /// spec is a new dep like any other, and a second spec's own
    /// main package is a package the submission provides. The
    /// spec is `<package>.spec` when it exists, else the first
    /// readable `*.spec` in the package listing. Reads ride the
    /// route the credentials allow (authenticated when held,
    /// public otherwise), so a hidden package reads with
    /// credentials and a public one without. Any read failure
    /// other than a missing file or package propagates: a failed
    /// read must not silently skip the check. A spec the listing
    /// advertised that fails to read is tried against the next
    /// listed spec first — only when none reads does the failure
    /// propagate, never as no spec. The listing itself is
    /// best-effort once the package-named spec reads and the
    /// package is gone: a listing that 404s leaves the check
    /// on that spec, recorded on the debug channel, instead of
    /// failing a filing the single spec already answers; any
    /// other listing failure propagates, like the primary read.
    fn spec_requires(&self, project: &str, package: &str) -> Result<Option<SpecInfo>, GeectlError> {
        let spec = format!("{package}.spec");
        match self.spec_text(project, package, &spec) {
            Ok(text) => {
                let mut info = parse_spec(&text);
                pin_own_name_macros(&mut info);
                self.merge_listed_specs(project, package, &mut info, &[spec.as_str()])?;
                Ok(Some(info))
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let listing = match self.spec_listing(project, package) {
                    Ok(listing) => listing,
                    Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
                    Err(err) => return Err(err),
                };
                let mut specs: Vec<&str> = listing
                    .entries
                    .iter()
                    .map(|entry| entry.name.as_str())
                    .filter(|name| has_suffix_ci(name, ".spec"))
                    .collect();
                specs.sort_unstable();
                // The listing advertised these specs: a read that
                // 404s tries the next one, and when none reads the
                // failure propagates — a listed spec that cannot be
                // read must not silently skip the check.
                let mut merged: Option<SpecInfo> = None;
                let mut last_not_found: Option<GeectlError> = None;
                for spec in specs {
                    match self.spec_text(project, package, spec) {
                        Ok(text) => {
                            let mut info = parse_spec(&text);
                            pin_own_name_macros(&mut info);
                            match merged.as_mut() {
                                Some(base) => base.merge(info),
                                None => merged = Some(info),
                            }
                        }
                        Err(err) if err.kind() == ErrorKind::NotFound => {
                            last_not_found = Some(err);
                        }
                        Err(err) => return Err(err),
                    }
                }
                match merged {
                    Some(info) => Ok(Some(info)),
                    None => match last_not_found {
                        Some(err) => Err(err),
                        None => Ok(None),
                    },
                }
            }
            Err(err) => Err(err),
        }
    }

    /// Union the package's other listed specs into `info`:
    /// every `*.spec` in the listing except the ones already
    /// read. A listed spec that 404s is skipped — the listing
    /// advertised it, but it is gone — and a read failure other
    /// than a missing file propagates, like the primary read.
    /// A listing that 404s leaves `info` as it is, recorded on
    /// the debug channel: the package is gone between reads,
    /// and the spec already read answers the check on its own.
    /// Any other listing failure propagates — a transient
    /// failure must not silently skip the second spec's
    /// `Requires:`.
    fn merge_listed_specs(
        &self,
        project: &str,
        package: &str,
        info: &mut SpecInfo,
        read: &[&str],
    ) -> Result<(), GeectlError> {
        let listing = match self.spec_listing(project, package) {
            Ok(listing) => listing,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                self.debug.emit(&format!(
                    "decision: cannot list the specs of {project}/{package} to union them ({err}); checking the already-read spec alone"
                ));
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        let mut specs: Vec<&str> = listing
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .filter(|name| has_suffix_ci(name, ".spec") && !read.contains(name))
            .collect();
        specs.sort_unstable();
        for spec in specs {
            match self.spec_text(project, package, spec) {
                Ok(text) => {
                    let mut other = parse_spec(&text);
                    pin_own_name_macros(&mut other);
                    info.merge(other);
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    self.debug.emit(&format!(
                        "decision: listed spec {project}/{package}/{spec} is gone; skipping it"
                    ));
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    /// Read one spec file of a package, on the route the
    /// credentials allow. A missing file is `NotFound`, never an
    /// empty read.
    fn spec_text(&self, project: &str, package: &str, file: &str) -> Result<String, GeectlError> {
        if self.obs.has_auth() {
            self.obs.authed_cat(project, package, file)
        } else {
            self.obs.cat(project, package, file, None)
        }
    }

    /// List a package's files, on the route the credentials
    /// allow. A missing package is `NotFound`.
    fn spec_listing(&self, project: &str, package: &str) -> Result<DirectoryListing, GeectlError> {
        if self.obs.has_auth() {
            self.obs.authed_directory_listing(project, package, &[])
        } else {
            self.obs.directory_listing(project, package, None, false)
        }
    }

    /// List a package's files with the link expanded, on the route
    /// the credentials allow: the expanded form of
    /// [`Self::spec_listing`], for the validator check — a linked
    /// package shows the spec it builds from, not the link delta.
    fn spec_listing_expanded(
        &self,
        project: &str,
        package: &str,
    ) -> Result<DirectoryListing, GeectlError> {
        if self.obs.has_auth() {
            self.obs
                .authed_directory_listing(project, package, &[("expand", "1")])
        } else {
            self.obs
                .directory_listing_expanded_rev(project, package, None)
        }
    }

    /// Read one file of a package with the link expanded, on the
    /// route the credentials allow: the expanded form of
    /// [`Self::spec_text`].
    fn spec_text_expanded(
        &self,
        project: &str,
        package: &str,
        file: &str,
    ) -> Result<String, GeectlError> {
        self.obs.cat_expanded(project, package, file, None)
    }

    /// The file set the validators read a package through, and
    /// whether it is expanded: the expanded listing when the plain
    /// listing carries a `_link` — the link target holds the spec
    /// the package builds from — else the plain listing itself,
    /// which carries the same files for a package without a link.
    /// A link whose target does not resolve keeps the plain listing:
    /// the check runs on the delta instead of failing a filing for
    /// a broken link.
    fn listing_for_validators(
        &self,
        project: &str,
        package: &str,
        plain: DirectoryListing,
    ) -> Result<(DirectoryListing, bool), GeectlError> {
        if !plain.entries.iter().any(|entry| entry.name == "_link") {
            return Ok((plain, false));
        }
        match self.spec_listing_expanded(project, package) {
            Ok(expanded) => Ok((expanded, true)),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                self.debug.emit(&format!(
                    "decision: link in {project}/{package} does not resolve; validating the link delta"
                ));
                Ok((plain, false))
            }
            Err(err) => Err(err),
        }
    }

    /// Log the would-be submit request in full, for the dry-run
    /// plan: source, target, description, `.changes` entry, and the
    /// payload XML. The `allow` call already recorded the would-do
    /// line; these are the detail lines.
    fn log_would_be_submit_request(&self, payload: &SrPayload) {
        self.dry_run
            .note("--- would-be submit request (dry-run) ---");
        self.dry_run.note(&format!(
            "source: {}/{}",
            payload.source_project, payload.source_package
        ));
        self.dry_run.note(&format!(
            "target: {}/{}",
            payload.target_project, payload.target_package
        ));
        self.dry_run
            .note(&format!("description: {}", payload.description()));
        self.dry_run
            .note(&format!("changes entry: {}", payload.changes_entry));
        // The plan shows what would be filed, so it renders with
        // the filer's login like the live path does — see
        // [`SrPayload::to_xml_for_filer`].
        self.dry_run
            .note(&payload.to_xml_for_filer(self.obs.credentials().username()));
        self.dry_run.note("--- end of would-be submit request ---");
    }

    /// Supersede each of `ids` with `new_id`, in order, returning
    /// the superseded ids; `kind` names the request type in the
    /// failure message ("submit request", "maintenance incident
    /// request"). A target a concurrent filing already closed is
    /// skipped, not aborted on: the server refuses any transition
    /// out of a final state, so a supersede of an already-superseded
    /// target fails even though the goal — the target closed — is
    /// met, and aborting on it would leave the rest of the list
    /// open. The re-read decides, not the error text: a failure
    /// whose target is not in a final state aborts the list, naming
    /// the new id, the id that failed, and every id not yet
    /// superseded (the failed one plus the ones not yet attempted),
    /// so the caller finishes the supersede manually.
    /// One post-create sweep for one search target: re-read the open
    /// requests for the target once, with their creators, and
    /// partition them — own ones older than the new filing queue for
    /// supersede, foreign ones are reported, the new filing itself,
    /// ids already queued, and the exempted refile id are skipped.
    /// A read failure does not strand the queued supersedes: it runs
    /// them and reports the failure with the caller's report. The
    /// single with-creators read is the point: two reads can
    /// disagree — a request that closes between them reads as
    /// foreign in the difference. `filer` is the creator the create
    /// response named: the identity the sweep classifies against
    /// when the credentials carry no username of their own.
    #[allow(clippy::too_many_arguments)]
    fn sweep_after_create(
        &self,
        target: &ActionTarget<'_>,
        new_id: &str,
        filer: &str,
        queued: &mut Vec<String>,
        foreign: &mut Vec<String>,
        except: Option<u64>,
        report: &SweepReport<'_>,
    ) -> Result<(), GeectlError> {
        let pairs = match self.obs.open_action_request_ids_with_creators(target) {
            Ok(pairs) => pairs,
            Err(err) => {
                return Err(self.sweep_read_failed(err, queued, new_id, foreign, report));
            }
        };
        // The new filing's numeric id, for the ordering rule below.
        // Server-assigned ids increase, so a request created before
        // this filing has a lower id; one that does not parse cannot
        // be ordered and is never superseded here.
        let new_numeric = new_id.parse::<u64>().ok();
        let username = self.obs.credentials().username().unwrap_or(filer);
        let mut older: Vec<String> = Vec::new();
        for (oid, creator) in pairs {
            // The new filing matches its own identity: never
            // supersede it with itself, and never re-queue an id the
            // pre-create read already queued — the refile old id
            // rides there. An id that does not parse cannot be the
            // exempted one: it is swept, rather than skipped on a
            // failed comparison.
            if oid == new_id || queued.contains(&oid) {
                continue;
            }
            if let Some(n) = except {
                if oid.parse::<u64>() == Ok(n) {
                    continue;
                }
            }
            if creator.as_deref() == Some(username) {
                // Only an older own request is superseded: a newer
                // own request belongs to a concurrent filing that is
                // converging on it, and superseding it here while
                // that filing supersedes this one would leave zero
                // open requests instead of one.
                if new_numeric.is_some_and(|n| oid.parse::<u64>().is_ok_and(|o| o < n)) {
                    older.push(oid);
                }
            } else if !foreign.contains(&oid) {
                foreign.push(oid);
            }
        }
        if !older.is_empty() {
            let what = match target.target_package {
                Some(package) => format!("{}/{}", target.target_project, package),
                None => target.target_project.to_string(),
            };
            self.debug.emit(&format!(
                "decision: open {} request(s) {} already target {what}; superseding them with the new request",
                report.action_type,
                older.join(", ")
            ));
            for oid in older {
                queued.push(oid);
            }
        }
        Ok(())
    }

    fn supersede_all(
        &self,
        ids: &[String],
        new_id: &str,
        kind: &str,
    ) -> Result<Vec<String>, GeectlError> {
        let mut done = Vec::new();
        for (index, old_id) in ids.iter().enumerate() {
            match self.obs.supersede_request(old_id, new_id) {
                Ok(()) => done.push(old_id.clone()),
                Err(err) => {
                    if self.request_already_closed(old_id) {
                        self.debug.emit(&format!(
                            "decision: {kind} {old_id} already closed; skipping its supersede with {new_id}"
                        ));
                        continue;
                    }
                    let remaining: Vec<&str> = ids[index..].iter().map(String::as_str).collect();
                    return Err(GeectlError::new(
                        err.kind(),
                        format!(
                            "filed {kind} {new_id} but could not supersede {old_id}: {}; {kind}s {} still need superseding — supersede them manually with the new id",
                            err.context,
                            remaining.join(", ")
                        ),
                    )
                    .with_status_opt(err.status()));
                }
            }
        }
        Ok(done)
    }

    /// Whether `id` is already in a final state (superseded,
    /// accepted, revoked, or deleted): the target a concurrent
    /// filing closed first. A re-read failure reads as not closed
    /// — the original supersede error stands, so a transport
    /// failure never masks as convergence.
    fn request_already_closed(&self, id: &str) -> bool {
        match self.obs.show_request(id) {
            Ok(request) => request.state.name.is_final(),
            Err(_) => false,
        }
    }

    /// The sweep's read failed after the create: the queued
    /// supersedes still run — a failed read must not silently drop
    /// the ids the pre-create check (or an earlier package's sweep)
    /// already queued — and the error names the new request and
    /// says how to converge. When the queued supersede itself
    /// fails, its error stands: it names the new id and the ids
    /// still to supersede, which is what the caller must act on. The
    /// report wording is built by the caller: with token
    /// credentials a re-run cannot converge, so the incident's
    /// token branch names the search that lists the open incidents
    /// for the source instead of naming an id the read never saw.
    fn sweep_read_failed(
        &self,
        err: GeectlError,
        to_supersede: &[String],
        new_id: &str,
        foreign: &[String],
        report: &SweepReport<'_>,
    ) -> GeectlError {
        let superseded = match self.supersede_all(to_supersede, new_id, report.kind) {
            Ok(superseded) => superseded,
            Err(supersede_err) => return supersede_err,
        };
        let mut message = format!(
            "filed {} {new_id}: the post-create sweep could not re-read the open {}: {}; the filed request stands — {}",
            report.kind, report.open_noun, err.context, report.advice,
        );
        if !superseded.is_empty() {
            message.push_str(&format!(
                "; superseded {} despite the failed read",
                superseded.join(", ")
            ));
        }
        if !foreign.is_empty() {
            message.push_str(&format!(
                "; foreign open {} request(s) {} for the same identity were already seen",
                report.action_type,
                foreign.join(", ")
            ));
        }
        GeectlError::new(err.kind(), message).with_status_opt(err.status())
    }

    /// Re-verify each foreign id at report time: a request that
    /// left the open set between the sweep's read and now is
    /// already closed, so reporting it would name an id that is no
    /// longer open. Only a re-read that proves it closed drops it —
    /// a re-read failure keeps it, so a transport failure never
    /// silently drops a duplicate.
    fn foreign_still_open(&self, foreign: &[String]) -> Vec<String> {
        foreign
            .iter()
            .filter(|id| match self.obs.show_request(id) {
                Ok(request) => request.state.name.is_open(),
                Err(_) => true,
            })
            .cloned()
            .collect()
    }

    /// File `payload` as a maintenance incident request. Returns the
    /// filed request in live mode, or None in dry-run (nothing was
    /// filed). The payload is validated before either path is taken.
    /// An open maintenance incident request already targeting any
    /// of the payload's sources is superseded with the
    /// new one, like osc — but only the authenticated user's own
    /// (one check per source package); a filing without a release
    /// project supersedes any open incident for the same source
    /// package and target, whatever release project it resolved
    /// to — that over-supersedes the narrow cases where the
    /// link-derived release project differs. A foreign open incident
    /// still refuses the filing, and with token credentials (no
    /// username) any open incident refuses. After the create the
    /// sweep re-reads the open incidents and supersedes any own
    /// incident the pre-check did not see — only an older one, so
    /// the newer filing wins; under token credentials the filer is
    /// the creator the create response named. The filing pins
    /// `source_rev` (`addrevision=1`), so the incident freezes the
    /// exact source it was filed against. The payload carries no
    /// sourceupdate by default; see
    /// [`MaintenanceIncidentPayload::with_cleanup`] for the opt-in
    /// branch cleanup on accept.
    /// An own open incident is superseded, a foreign open incident
    /// refuses the filing, and the post-create sweep below re-reads
    /// the open incidents.
    pub fn file_maintenance_incident(
        &self,
        payload: &MaintenanceIncidentPayload,
    ) -> Result<Option<FiledMaintenanceIncident>, GeectlError> {
        self.file_maintenance_incident_with_except(payload, None)
    }

    /// The search target for one source package's maintenance
    /// incident identity: the target, the source package, and the
    /// release project — the server's incident identity
    /// (`uniq_key`); the source project is not part of it, so an
    /// equivalent incident from another branch matches too.
    fn maintenance_incident_target<'p>(
        payload: &'p MaintenanceIncidentPayload,
        package: &'p str,
    ) -> ActionTarget<'p> {
        ActionTarget {
            action_type: "maintenance_incident",
            source_project: None,
            source_package: Some(package),
            target_project: &payload.target_project,
            target_package: None,
            target_repository: None,
            shape: ActionShape::ReleaseProject(payload.target_releaseproject.as_deref()),
        }
    }

    /// The search target for one submit hop: the source and target
    /// in one submit action — the forward supersede identity. The
    /// search narrows server-side on source/target/type/state; the
    /// shape narrows client-side to one action naming the whole hop.
    fn submit_hop_target<'p>(payload: &'p SrPayload) -> ActionTarget<'p> {
        ActionTarget {
            action_type: "submit",
            source_project: Some(&payload.source_project),
            source_package: Some(&payload.source_package),
            target_project: &payload.target_project,
            target_package: Some(&payload.target_package),
            target_repository: None,
            shape: ActionShape::SubmitHop {
                source_project: &payload.source_project,
                source_package: &payload.source_package,
                target_project: &payload.target_project,
                target_package: &payload.target_package,
            },
        }
    }

    /// The open maintenance-incident request ids for `target` with
    /// the creator each search response names, minus the exempted
    /// refile id — one search, so the open list and the ownership
    /// partition a caller derives from it cannot disagree.
    fn open_maintenance_incident_ids_with_creators(
        &self,
        target: &ActionTarget<'_>,
        except: Option<u64>,
    ) -> Result<Vec<(String, Option<String>)>, GeectlError> {
        let pairs = self.obs.open_action_request_ids_with_creators(target)?;
        Ok(pairs
            .into_iter()
            .filter(|(id, _)| Self::id_is_not_excepted(id, except))
            .collect())
    }

    /// The pre-create check for a maintenance incident filing: the
    /// named old request of a refile names this filing's target, and
    /// an open incident for the same identity is superseded when it
    /// is the authenticated user's own, refused when it is foreign.
    /// Returns the ids to supersede with the new request. Runs
    /// before the dry-run branch, like the submit path's checks, so
    /// a dry-run plan never promises a filing the live check would
    /// refuse.
    fn check_no_open_maintenance_incident(
        &self,
        payload: &MaintenanceIncidentPayload,
        except: Option<u64>,
    ) -> Result<Vec<String>, GeectlError> {
        // The named old request of a refile names this filing's
        // target, like the submit refile guard — a mistyped --supersede
        // refuses here, before anything is filed, never links unrelated
        if let Some(old) = except {
            self.validate_refile_maintenance_old_id(payload, &old.to_string())?;
        }
        // An open maintenance incident for the same identity
        // is superseded, like osc (`check_existing_maintenance_requests`
        // prompts to supersede; the shim files non-interactively, so
        // it supersedes) — but only the authenticated user's own:
        // superseding another user's request 403s and aborts the
        // rest, so a foreign open incident still refuses the filing.
        // With token credentials (no username) ownership cannot be
        // checked, so any open incident refuses. One check per
        // source package — an incident carries one action per source.
        // The match mirrors the server's incident identity
        // (`uniq_key`: target, source package, release project) — the
        // source project is not part of it, so an equivalent incident
        // from another branch supersedes or blocks too, and the server
        // would not catch it (no cross-request duplicate check).
        let mut to_supersede: Vec<String> = Vec::new();
        for package in &payload.source_packages {
            let target = Self::maintenance_incident_target(payload, package);
            let what = format!("{} for {}", payload.target_project, package);
            // One search, one snapshot: the open list and the
            // ownership partition come from the same response. Two
            // reads can disagree — an incident a concurrent filing
            // superseded between them is open in the first and gone
            // in the second, so the difference reads as foreign and
            // refuses a filing that should supersede it. The sweep
            // re-verifies a foreign incident before reporting it;
            // the pre-create refusal has no such second chance.
            let pairs = self.open_maintenance_incident_ids_with_creators(&target, except)?;
            if pairs.is_empty() {
                self.debug.emit(&format!(
                    "decision: no open maintenance_incident request targets {what}; filing"
                ));
                continue;
            }
            let open: Vec<String> = pairs.iter().map(|(id, _)| id.clone()).collect();
            let Some(username) = self.obs.credentials.username() else {
                self.debug.emit(&format!(
                    "decision: open maintenance_incident request(s) {} already target {what}; refusing to file without a username to check ownership",
                    open.join(", ")
                ));
                self.refuse_if_open(open, &what, "maintenance_incident", except, |blocking| {
                    format!("{what} ({})", blocking.join(", "))
                })?;
                // The open list is non-empty and already
                // except-filtered, so the refusal above always
                // errors; the check never falls through to the
                // ownership partition without a username.
                unreachable!("token credentials with an open incident always refuse");
            };
            let mut own: Vec<String> = Vec::new();
            let mut foreign: Vec<String> = Vec::new();
            for (id, creator) in pairs {
                if creator.as_deref() == Some(username) {
                    own.push(id);
                } else {
                    foreign.push(id);
                }
            }
            if !foreign.is_empty() {
                self.refuse_if_open(foreign, &what, "maintenance_incident", except, |blocking| {
                    format!("{what} ({})", blocking.join(", "))
                })?;
                // The foreign list is non-empty, so the refusal
                // above always errors; the check never falls
                // through to supersede a foreign request.
                unreachable!("a foreign open incident always refuses");
            }
            self.debug.emit(&format!(
                "decision: open maintenance_incident request(s) {} already target {what}; superseding with the new request",
                own.join(", ")
            ));
            for id in own {
                if !to_supersede.contains(&id) {
                    to_supersede.push(id);
                }
            }
        }
        Ok(to_supersede)
    }

    fn file_maintenance_incident_with_except(
        &self,
        payload: &MaintenanceIncidentPayload,
        except: Option<u64>,
    ) -> Result<Option<FiledMaintenanceIncident>, GeectlError> {
        payload.validate_semantics()?;
        payload.validate_xml()?;
        payload.check_cleanup_scope()?;
        let sources = payload
            .source_packages
            .iter()
            .map(|package| format!("{}/{}", payload.source_project, package))
            .collect::<Vec<String>>()
            .join(", ");
        // The pre-create check runs before the dry-run branch, like
        // the submit path's checks: a dry-run plan must refuse a
        // filing the live check would refuse. Without credentials a
        // dry-run cannot run the searches, so it records the skip in
        // the plan instead.
        let checked = self.dedup_check_or_skip_in_dry_run(
            "open-incident check skipped: no OBS credentials in dry-run; the live filing checks for an open incident for the same identity first",
            || self.check_no_open_maintenance_incident(payload, except),
        )?;
        let dedup_checked = checked.is_some();
        let mut to_supersede = checked.unwrap_or_default();
        let allow_action = if dedup_checked {
            format!(
                "file maintenance incident request for {sources} to {}",
                payload.target_project
            )
        } else {
            format!(
                "file maintenance incident request for {sources} to {} (unverified: dry-run does not check the refile target or for an open incident for the same identity)",
                payload.target_project
            )
        };
        if !self.dry_run.allow(&allow_action) {
            self.dry_run
                .note("--- would-be maintenance incident request (dry-run) ---");
            for package in &payload.source_packages {
                self.dry_run
                    .note(&format!("source: {}/{}", payload.source_project, package));
            }
            self.dry_run
                .note(&format!("target: {}", payload.target_project));
            self.dry_run
                .note(&format!("description: {}", payload.description));
            self.dry_run.note(&payload.to_xml());
            self.dry_run
                .note("--- end of would-be maintenance incident request ---");
            self.dry_run.note(&format!(
                "would: supersede any open maintenance incident request for {sources} to {} with the new request{}",
                payload.target_project,
                if dedup_checked {
                    ""
                } else {
                    " (unverified: dry-run does not check for an open incident for the same identity)"
                }
            ));
            return Ok(None);
        }
        let xml = payload.to_xml();
        let (id, filer) = self.obs.create_request_with_add_revision(&xml)?;
        // The post-create sweep: the pre-create check and the
        // create are not atomic — a concurrent filing for the same
        // identity can land between them, and the server runs no
        // cross-request duplicate check, so both filings would stay
        // open. Re-read the open incidents per source and supersede
        // any own incident the pre-check did not see (other than
        // this filing itself): a retry after a half-applied filing
        // and a concurrent filing converge to one open incident
        // instead of two. A foreign incident found here is
        // reported, not silently left standing next to the new
        // filing. A sweep read failure does not strand the queued
        // supersedes: they still run, and the error names the new
        // incident and says how to converge.
        let mut foreign: Vec<String> = Vec::new();
        // With token credentials (no username) the pre-create check
        // refuses on any open incident, so a re-run does not
        // converge the way it does with a username: the sweep
        // failure advice says so.
        let token = self.obs.credentials.username().is_none();
        for package in &payload.source_packages {
            let target = Self::maintenance_incident_target(payload, package);
            let advice = incident_sweep_advice(&target, token);
            self.sweep_after_create(
                &target,
                &id,
                &filer,
                &mut to_supersede,
                &mut foreign,
                except,
                &SweepReport {
                    kind: "maintenance incident request",
                    open_noun: "incidents",
                    advice: &advice,
                    action_type: "maintenance_incident",
                },
            )?;
        }
        let superseded = self.supersede_all(&to_supersede, &id, "maintenance incident request")?;
        // A foreign incident is re-verified still open at report
        // time: one that closed between the sweep's reads is not
        // reported as a duplicate standing next to the new filing.
        let foreign = self.foreign_still_open(&foreign);
        if !foreign.is_empty() {
            // The filing stands: the error names the filed id
            // first, in the stable `filed <kind> <id>:` form, and
            // is not InvalidInput — a retrying caller must not
            // file again.
            return Err(GeectlError::new(
                ErrorKind::FiledForeignDuplicate,
                format!(
                    "filed maintenance incident request {id}: duplicates foreign open maintenance_incident request(s) {} for the same identity; the duplicate stands — decline the new request or coordinate with the other filer{}",
                    foreign.join(", "),
                    if token {
                        "; this token cannot supersede a foreign request"
                    } else {
                        ""
                    }
                ),
            ));
        }
        Ok(Some(FiledMaintenanceIncident { id, superseded }))
    }

    /// File `payload` as a new maintenance incident request and
    /// supersede `old_id` with it: the full refile flow, same order
    /// guarantee as [`SrFiling::refile`] — file first, supersede
    /// second, so `superseded_by` always names a request that
    /// exists. The named old request must name the payload's target
    /// (see [`SrFiling::validate_refile_maintenance_old_id`]); a
    /// mistyped id refuses before anything is filed. Returns the filed
    /// request in live mode, with the superseded ids — the
    /// auto-superseded ones first, then the old id — or None in
    /// dry-run (nothing was filed or superseded).
    pub fn refile_maintenance_incident(
        &self,
        payload: &MaintenanceIncidentPayload,
        old_id: &str,
    ) -> Result<Option<FiledMaintenanceIncident>, GeectlError> {
        self.refile_with(
            |except| self.file_maintenance_incident_with_except(payload, except),
            old_id,
            "maintenance incident",
        )
    }

    /// The search target for one maintenance release identity: the
    /// target project and the target package — the server's release
    /// identity (`uniq_key`); the source is not part of it, so a
    /// release of another source package to the same target matches
    /// too, and a release of the same source package under another
    /// target package does not. The match also covers the target's
    /// prefix family when `prefix_family` is set: the server refuses
    /// a release when an open release targets `<prefix>.anything` —
    /// the target minus a trailing numeric incident suffix — so the
    /// search leaves the package out and the shape narrows to the
    /// exact target plus that family. A patchinfo source refuses on
    /// the exact target only, so it passes false.
    fn maintenance_release_target<'p>(
        payload: &'p MaintenanceReleasePayload,
        target_package: &'p str,
        prefix_family: bool,
    ) -> ActionTarget<'p> {
        ActionTarget {
            action_type: "maintenance_release",
            source_project: None,
            source_package: None,
            target_project: &payload.target_project,
            target_package: Some(target_package),
            target_repository: None,
            shape: ActionShape::MaintenanceReleaseTarget {
                target_package,
                prefix_family,
            },
        }
    }

    /// True when the source package `package` in `project` is a
    /// patchinfo: its file listing carries a `_patchinfo` entry —
    /// the same read the server's release check makes
    /// (`BsRequestActionMaintenanceRelease#check_permissions!`).
    /// A missing package is an error, never false: a release from a
    /// package that is not there cannot be filed, and guessing
    /// non-patchinfo would widen the refusal to a family the server
    /// does not refuse on.
    fn source_is_patchinfo(&self, project: &str, package: &str) -> Result<bool, GeectlError> {
        let listing = self.spec_listing(project, package)?;
        Ok(listing.entries.iter().any(|file| file.name == "_patchinfo"))
    }

    /// File `payload` as a new maintenance release request: release
    /// an accepted maintenance incident into its update project.
    /// Returns the new OBS request id in live mode, or None in dry-run
    /// (nothing was filed). The payload is validated before either
    /// path is taken. An open maintenance release already
    /// targeting the same target package — or, for a
    /// non-patchinfo source, the same package prefix (the target
    /// minus a trailing numeric incident suffix, plus
    /// `.<anything>`) — refuses the filing (dedup); a
    /// release is filed once per incident, and there is no refile
    /// for it — the server refuses to create a release while an open
    /// one targets the same target package or prefix family, so a
    /// file-first refile can never succeed. Decline the
    /// open release first (`request decline`), then file again. The
    /// filing pins `source_rev` (`addrevision=1`), so the release
    /// freezes the exact incident revision it was filed against. The
    /// payload carries no sourceupdate: the incident project is the
    /// maintenance record, not a throwaway branch. Any open release
    /// for the same target refuses the filing; no post-create sweep
    /// runs.
    pub fn file_maintenance_release(
        &self,
        payload: &MaintenanceReleasePayload,
    ) -> Result<Option<String>, GeectlError> {
        payload.validate_semantics()?;
        payload.validate_xml()?;
        let sources = payload
            .source_packages
            .iter()
            .map(|package| format!("{}/{}", payload.source_project, package))
            .collect::<Vec<String>>()
            .join(", ");
        // The open-release check runs before the dry-run branch,
        // like the submit path's checks: a dry-run plan must refuse a
        // filing the live check would refuse. Without credentials a
        // dry-run cannot run the search, so it records the skip in
        // the plan instead.
        let dedup_checked = self
            .dedup_check_or_skip_in_dry_run(
                "open-release check skipped: no OBS credentials in dry-run; the live filing checks for an open release targeting the same package or, for a non-patchinfo source, its prefix family first",
                || {
                    // Live filing needs credentials before any read: the
                    // patchinfo listing below falls back to the public route
                    // without them, so a hidden incident's public NotFound would
                    // mask the missing-credentials error. The search fails fast
                    // on its own, but it runs after the listing.
                    if !self.obs.has_auth() {
                        return Err(GeectlError::new(
                            ErrorKind::MissingCredentials,
                            format!(
                                "filing a maintenance release requires OBS credentials {OBS_CREDENTIALS_HINT}"
                            ),
                        ));
                    }
                    // An open maintenance release for the same identity
                    // refuses the filing, like a change-devel or add-role filing.
                    // The server refuses the create too (400 on an open release
                    // for the same target or prefix family), so the client-side
                    // refusal is the clearer error, and the remedy names the
                    // next step: decline the open release, then file again. One
                    // search for the whole filing — every action shares the
                    // target project, and the search leaves the target package
                    // out (the family cannot be expressed in the match), so the
                    // body is identical per action and only the shape narrowing
                    // differs. The match mirrors the server's release identity
                    // (`uniq_key`: target project and package) plus, for a
                    // non-patchinfo source, the target's prefix family (the
                    // target minus a trailing numeric incident suffix, plus
                    // `.<anything>`): the source is not part of it, so a release
                    // of another source package to the same target blocks too,
                    // and the same source package under another target package
                    // does not. A patchinfo source refuses on the exact target
                    // only, so the source listing names the branch per action.
                    // The payload validates one target per source, so a first
                    // target package always exists; its package is unused by
                    // the search, only the project matters.
                    let first_target_package = payload.target_packages.first().ok_or_else(|| {
                        GeectlError::new(
                            ErrorKind::InternalError,
                            "a validated maintenance release payload names no target package",
                        )
                    })?;
                    let search_target =
                        Self::maintenance_release_target(payload, first_target_package, true);
                    let search_body = self.obs.open_action_request_body(&search_target)?;
                    for (source_package, target_package) in payload
                        .source_packages
                        .iter()
                        .zip(payload.target_packages.iter())
                    {
                        let prefix_family =
                            !self.source_is_patchinfo(&payload.source_project, source_package)?;
                        let target = Self::maintenance_release_target(
                            payload,
                            target_package,
                            prefix_family,
                        );
                        let what = format!("{}/{}", payload.target_project, target_package);
                        self.check_no_open_action_request_in_body(&search_body, &target, &what, None)
                            .map_err(|err| {
                                GeectlError::new(
                                    err.kind(),
                                    format!(
                                        "{}; decline the open request first, then file again",
                                        err.context
                                    ),
                                )
                            })?;
                    }
                    Ok(())
                },
            )?
            .is_some();
        let allow_action = if dedup_checked {
            format!(
                "file maintenance release request for {sources} to {}",
                payload.target_project
            )
        } else {
            format!(
                "file maintenance release request for {sources} to {} (unverified: dry-run does not check for an open release targeting the same package or, for a non-patchinfo source, its prefix family)",
                payload.target_project
            )
        };
        if !self.dry_run.allow(&allow_action) {
            self.dry_run
                .note("--- would-be maintenance release request (dry-run) ---");
            for (package, target_package) in payload
                .source_packages
                .iter()
                .zip(payload.target_packages.iter())
            {
                self.dry_run
                    .note(&format!("source: {}/{package}", payload.source_project));
                self.dry_run.note(&format!(
                    "target: {}/{}",
                    payload.target_project, target_package
                ));
            }
            self.dry_run
                .note(&format!("description: {}", payload.description));
            self.dry_run.note(&payload.to_xml());
            self.dry_run
                .note("--- end of would-be maintenance release request ---");
            return Ok(None);
        }
        let xml = payload.to_xml();
        let (id, _) = self.obs.create_request_with_query(
            &xml,
            &[("cmd", "create"), ("addrevision", "1")],
            "maintenance release",
        )?;
        Ok(Some(id))
    }

    /// File `payload` as a new release request: release a normal
    /// project (or packages in it) through its manual release
    /// targets, without rebuilding. Returns the new OBS request id
    /// in live mode, or None in dry-run (nothing was filed). The
    /// payload is validated before either path is taken. An open
    /// release already targeting the same source refuses the
    /// filing (dedup); the server does not refuse duplicates — it
    /// files a second identical release — so the client-side check is
    /// the only guard, and the remedy names the next step: decline
    /// the open release first, then file again. The filing pins
    /// `source_rev` (`addrevision=1`), so the release freezes the
    /// exact source revision it was filed against. The payload
    /// carries no sourceupdate and no target: the server resolves
    /// the release target from the source project's release targets.
    /// A source project with no release target refuses at filing
    /// (the server's `missing_action` 400): add a manual release
    /// target to the source project, then file again. The dedup is
    /// check-then-create: two concurrent filings of the same source
    /// can both pass the check and file duplicates — the server files
    /// duplicates happily, so there is no backstop. The window is
    /// narrow (one search plus one create); concurrent duplicate
    /// filings are an accepted limitation.
    pub fn file_release(&self, payload: &ReleasePayload) -> Result<Option<String>, GeectlError> {
        payload.validate_semantics()?;
        payload.validate_xml()?;
        let sources = if payload.source_packages.is_empty() {
            payload.source_project.clone()
        } else {
            payload
                .source_packages
                .iter()
                .map(|package| format!("{}/{}", payload.source_project, package))
                .collect::<Vec<String>>()
                .join(", ")
        };
        // The open-release check runs before the dry-run branch,
        // like the submit path's checks: a dry-run plan must refuse a
        // filing the live check would refuse. Without credentials a
        // dry-run cannot run the search, so it records the skip in
        // the plan instead.
        let dedup_checked = self
            .dedup_check_or_skip_in_dry_run(
                "open-release check skipped: no OBS credentials in dry-run; the live filing checks for an open release targeting the same source first",
                || {
                    if payload.source_packages.is_empty() {
                        self.check_no_open_release(None, &payload.source_project)
                    } else {
                        for package in &payload.source_packages {
                            self.check_no_open_release(Some(package), &payload.source_project)?;
                        }
                        Ok(())
                    }
                },
            )?
            .is_some();
        let allow_action = if dedup_checked {
            format!("file release request for {sources}")
        } else {
            format!("file release request for {sources} (unverified: dry-run does not check for an open release targeting the same source)")
        };
        if !self.dry_run.allow(&allow_action) {
            self.dry_run
                .note("--- would-be release request (dry-run) ---");
            if payload.source_packages.is_empty() {
                self.dry_run
                    .note(&format!("source: {}", payload.source_project));
            } else {
                for package in &payload.source_packages {
                    self.dry_run
                        .note(&format!("source: {}/{package}", payload.source_project));
                }
            }
            self.dry_run.note(
                "target: resolved by the server from the source project's release targets (unverified: dry-run does not read the server)",
            );
            self.dry_run
                .note(&format!("description: {}", payload.description));
            self.dry_run.note(&payload.to_xml());
            self.dry_run.note("--- end of would-be release request ---");
            return Ok(None);
        }
        let xml = payload.to_xml();
        let (id, _) = self.obs.create_request_with_query(
            &xml,
            &[("cmd", "create"), ("addrevision", "1")],
            "release",
        )?;
        Ok(Some(id))
    }

    /// Refuse when an open release request already targets the same
    /// source: the per-source dedup for [`SrFiling::file_release`],
    /// mirroring [`check_no_open_action_request`] but searched on the
    /// source — a release names no target at filing time, so the
    /// target-scoped search cannot see it.
    fn check_no_open_release(
        &self,
        package: Option<&str>,
        source_project: &str,
    ) -> Result<(), GeectlError> {
        let what = match package {
            Some(package) => format!("{source_project}/{package}"),
            None => source_project.to_string(),
        };
        let open = self.obs.open_release_request_ids(source_project, package)?;
        self.refuse_if_open(open, &what, "release", None, |blocking| {
            format!("{what} ({})", blocking.join(", "))
        })
        .map_err(|err| {
            // The remedy names the next step: decline the open
            // release, then file again — the same wrap the
            // maintenance-release filing applies to its refusal.
            GeectlError::new(
                err.kind(),
                format!(
                    "{}; decline the open request first, then file again",
                    err.context
                ),
            )
        })
    }

    /// File `payload` as a change devel request: move the devel
    /// project of a package. Returns the new OBS request id in live
    /// mode, or None in dry-run (nothing was filed). The payload is
    /// validated before either path is taken. An open change
    /// devel request already targeting the same target
    /// is refused (dedup); the dedup keys on the target alone, and
    /// the source is not part of the identity. The server sets the
    /// devel project on accept; there is no branch cleanup to opt into.
    /// Any open change-devel request for the same target refuses
    /// the filing; no post-create sweep runs. A Factory target
    /// with a git-backed source refuses outright: the maintainers
    /// decline it, and the record lives in the Factory git file.
    pub fn file_change_devel(
        &self,
        payload: &ChangeDevelPayload,
    ) -> Result<Option<String>, GeectlError> {
        payload.validate_semantics()?;
        payload.validate_xml()?;
        // A git-backed source cannot be recorded as a devel
        // project by a change_devel request: the Factory
        // maintainers decline it, and the authoritative record
        // is the Factory git file. An input validation, so the
        // refusal runs before the dry-run gate: a dry-run plan
        // never prints "would file" for a filing the check
        // refuses. Scoped to Factory targets: only there is the
        // git file the record. Without credentials the
        // git-backed status may be unknowable — a hidden source
        // answers NotFound on the public read — and the dry-run
        // then fails closed instead of planning a filing the
        // live run would refuse.
        if payload.target_project == FACTORY_PROJECT {
            match self
                .obs
                .package_git_backed_or_unknown(&payload.source_project, &payload.source_package)?
            {
                Some(true) => {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "refusing to file change devel for {}/{} to {}/{}: the source package is git-backed (scmsync), so its devel record is maintained in openSUSE:Factory pkgs/_meta/devel_packages, not by a change_devel request",
                            payload.source_project,
                            payload.source_package,
                            payload.target_project,
                            payload.target_package
                        ),
                    ));
                }
                None if self.dry_run.enabled() => {
                    return Err(GeectlError::new(
                        ErrorKind::MissingCredentials,
                        format!(
                            "refusing to plan change devel for {}/{} to {}/{}: the git-backed status of the source package cannot be determined without credentials, so this dry-run cannot prove the live run would file it",
                            payload.source_project,
                            payload.source_package,
                            payload.target_project,
                            payload.target_package
                        ),
                    ));
                }
                _ => {}
            }
        }
        // The open change-devel check runs before the dry-run
        // branch, like the submit path's checks: a dry-run plan must
        // refuse a filing the live check would refuse. Without
        // credentials a dry-run cannot run the search, so it records
        // the skip in the plan instead.
        let dedup_checked = self
            .dedup_check_or_skip_in_dry_run(
                "open change-devel check skipped: no OBS credentials in dry-run; the live filing checks for an open change-devel request for the same target first",
                || {
                    // The match mirrors the server's change-devel identity
                    // (`uniq_key`: target project and package only) — the source
                    // is not part of it, so a request naming another new devel
                    // for the same target blocks too, and the server would not
                    // catch it (no cross-request duplicate check).
                    self.check_no_open_action_request(
                        &ActionTarget {
                            action_type: "change_devel",
                            source_project: None,
                            source_package: None,
                            target_project: &payload.target_project,
                            target_package: Some(&payload.target_package),
                            target_repository: None,
                            shape: ActionShape::Any,
                        },
                        &format!("{}/{}", payload.target_project, payload.target_package),
                        None,
                    )
                },
            )?
            .is_some();
        let allow_action = if dedup_checked {
            format!(
                "file change devel request for {}/{} to {}/{}",
                payload.source_project,
                payload.source_package,
                payload.target_project,
                payload.target_package
            )
        } else {
            format!(
                "file change devel request for {}/{} to {}/{} (unverified: dry-run does not check for an open change-devel request for the same target)",
                payload.source_project,
                payload.source_package,
                payload.target_project,
                payload.target_package
            )
        };
        if !self.dry_run.allow(&allow_action) {
            self.dry_run
                .note("--- would-be change devel request (dry-run) ---");
            self.dry_run.note(&format!(
                "source: {}/{}",
                payload.source_project, payload.source_package
            ));
            self.dry_run.note(&format!(
                "target: {}/{}",
                payload.target_project, payload.target_package
            ));
            self.dry_run
                .note(&format!("description: {}", payload.description));
            self.dry_run.note(&payload.to_xml());
            self.dry_run
                .note("--- end of would-be change devel request ---");
            return Ok(None);
        }
        let xml = payload.to_xml();
        let (id, _) = self
            .obs
            .create_request_with_query(&xml, &[("cmd", "create")], "submit")?;
        Ok(Some(id))
    }

    /// File `payload` as an add-role request: grant a person or a
    /// group a role on a project or a package. Returns the new OBS
    /// request id in live mode, or None in dry-run (nothing was
    /// filed). The payload is validated before either path is taken.
    /// An open add-role request already targeting the same
    /// project (and package, when the payload names one) is
    /// refused (dedup); the dedup keys on the target alone. The
    /// server grants the role on accept; there is no branch cleanup
    /// to opt into. The filing follows the same dedup rule as
    /// `request file`: an open request for the target blocks the
    /// filing outright. Any open add-role request for the same
    /// target refuses the filing; no post-create sweep runs.
    pub fn file_add_role(&self, payload: &AddRolePayload) -> Result<Option<String>, GeectlError> {
        payload.validate_semantics()?;
        payload.validate_xml()?;
        let target = match &payload.target_package {
            Some(package) => format!("{}/{}", payload.target_project, package),
            None => payload.target_project.clone(),
        };
        // The open add-role check runs before the dry-run branch,
        // like the submit path's checks: a dry-run plan must refuse a
        // filing the live check would refuse. Without credentials a
        // dry-run cannot run the search, so it records the skip in
        // the plan instead.
        let dedup_checked = self
            .dedup_check_or_skip_in_dry_run(
                "open add-role check skipped: no OBS credentials in dry-run; the live filing checks for an open add-role request for the same target first",
                || {
                    // The dedup keys on the target alone, stricter than the
                    // server: the server's add-role identity is target project
                    // and package, person name, and role, and it runs no
                    // cross-request duplicate check — a second grant on the same
                    // target would pass the server.
                    self.check_no_open_action_request(
                        &ActionTarget {
                            action_type: "add_role",
                            source_project: None,
                            source_package: None,
                            target_project: &payload.target_project,
                            target_package: payload.target_package.as_deref(),
                            target_repository: None,
                            shape: ActionShape::Any,
                        },
                        &target,
                        None,
                    )
                },
            )?
            .is_some();
        let allow_action = if dedup_checked {
            format!("file add-role request for {target}")
        } else {
            format!("file add-role request for {target} (unverified: dry-run does not check for an open add-role request for the same target)")
        };
        if !self.dry_run.allow(&allow_action) {
            self.dry_run
                .note("--- would-be add-role request (dry-run) ---");
            self.dry_run.note(&format!("target: {target}"));
            if let Some((name, role)) = &payload.person {
                self.dry_run.note(&format!("person: {name} as {role}"));
            }
            if let Some((name, role)) = &payload.group {
                self.dry_run.note(&format!("group: {name} as {role}"));
            }
            self.dry_run
                .note(&format!("description: {}", payload.description));
            self.dry_run.note(&payload.to_xml());
            self.dry_run
                .note("--- end of would-be add-role request ---");
            return Ok(None);
        }
        let xml = payload.to_xml();
        let (id, _) = self
            .obs
            .create_request_with_query(&xml, &[("cmd", "create")], "add_role")?;
        Ok(Some(id))
    }

    /// File `payload` as a delete request: delete a package, a
    /// repository, or a whole project. Returns the new OBS request id
    /// in live mode, or None in dry-run (nothing was filed). The
    /// payload is validated before either path is taken. An open
    /// delete request already targeting the same project (and
    /// package or repository, when the payload names one) is refused
    /// (dedup). The server deletes the target on accept. A package
    /// target that is the devel package of another package is
    /// refused, naming the dependents: filing is the delete once
    /// the request is accepted, so the guard runs at filing time.
    /// Move the devel link first with change_devel. Any open delete
    /// request for the same target refuses the filing; no post-create
    /// sweep runs.
    pub fn file_delete_request(
        &self,
        payload: &DeletePayload,
    ) -> Result<Option<String>, GeectlError> {
        payload.validate_semantics()?;
        payload.validate_xml()?;
        let target = match &payload.target {
            DeleteTarget::Package(package) => {
                format!("{}/{}", payload.target_project, package)
            }
            DeleteTarget::Repository(repository) => {
                format!("{} (repository {repository})", payload.target_project)
            }
            DeleteTarget::WholeProject => payload.target_project.clone(),
        };
        // The open-delete check and the devel guard run before the
        // dry-run branch, like the submit path's checks: a dry-run
        // plan must refuse a filing the live checks would refuse.
        // Without credentials a dry-run cannot run the searches, so
        // it records the skip in the plan instead.
        let dedup_checked = self
            .dedup_check_or_skip_in_dry_run(
                "open-delete check skipped: no OBS credentials in dry-run; the live filing checks for an open delete request for the same target first",
                || {
                    let (target_package, target_repository) = match &payload.target {
                        DeleteTarget::Package(package) => (Some(package.as_str()), None),
                        DeleteTarget::Repository(repository) => (None, Some(repository.as_str())),
                        DeleteTarget::WholeProject => (None, None),
                    };
                    self.check_no_open_action_request(
                        &ActionTarget {
                            action_type: "delete",
                            source_project: None,
                            source_package: None,
                            target_project: &payload.target_project,
                            target_package,
                            target_repository,
                            shape: ActionShape::DeleteTarget {
                                package: target_package,
                                repository: target_repository,
                            },
                        },
                        &target,
                        None,
                    )?;
                    // The devel guard, package targets only: a package that is
                    // the devel package of another package is refused, naming
                    // the dependents — filing the request deletes it on accept.
                    // Repository and whole-project targets carry no package to
                    // resolve dependents from.
                    if let DeleteTarget::Package(package) = &payload.target {
                        refuse_delete_of_devel_package(self.obs, &payload.target_project, package)?;
                    }
                    Ok(())
                },
            )?
            .is_some();
        let allow_action = if dedup_checked {
            format!("file delete request for {target}")
        } else {
            format!("file delete request for {target} (unverified: dry-run does not check for an open delete request for the same target)")
        };
        if !self.dry_run.allow(&allow_action) {
            self.dry_run
                .note("--- would-be delete request (dry-run) ---");
            self.dry_run.note(&format!("target: {target}"));
            self.dry_run
                .note(&format!("description: {}", payload.description));
            self.dry_run.note(&payload.to_xml());
            self.dry_run.note("--- end of would-be delete request ---");
            return Ok(None);
        }
        let xml = payload.to_xml();
        let (id, _) = self
            .obs
            .create_request_with_query(&xml, &[("cmd", "create")], "submit")?;
        Ok(Some(id))
    }

    /// Refuse when an open request already matches `target` exactly.
    /// The search filters on the action type server-side; the parser
    /// re-checks the type and narrows by shape (delete target shape,
    /// incident release project) where the search cannot. `except`,
    /// when set, is the request the refile flow is about to
    /// supersede: it is open by definition and does not block.
    /// `what` names the target in the refusal, e.g.
    /// `home:alice:branches:foo/foo`. A declined request is closed
    /// and does not block — only `new`/`review` requests are in the
    /// search.
    /// Whether `id` survives the exempted-refile-id filter: an id
    /// that does not parse cannot be the exempted one — it blocks,
    /// rather than being skipped on a failed comparison.
    fn id_is_not_excepted(id: &str, except: Option<u64>) -> bool {
        match except {
            None => true,
            Some(n) => id.parse::<u64>() != Ok(n),
        }
    }

    /// Drop the exempted refile id from a list of open request ids.
    fn without_except(ids: Vec<String>, except: Option<u64>) -> Vec<String> {
        ids.into_iter()
            .filter(|id| Self::id_is_not_excepted(id, except))
            .collect()
    }

    /// Refuse when any of `ids` — open requests, minus the exempted
    /// refile id — already targets `what`: the one dedup refusal,
    /// with the except-filter and the "not filing a duplicate"
    /// wording shared. `display` renders the blocking list for the
    /// refusal: the plain "{what} ({ids})" form, or the matched
    /// family members for a multi-action filing, which names the
    /// open request's target package instead of repeating the
    /// filing target.
    fn refuse_if_open(
        &self,
        ids: Vec<String>,
        what: &str,
        action_type: &str,
        except: Option<u64>,
        display: impl Fn(&[String]) -> String,
    ) -> Result<(), GeectlError> {
        let blocking = Self::without_except(ids, except);
        if blocking.is_empty() {
            self.debug.emit(&format!(
                "decision: no open {action_type} request targets {what}; filing"
            ));
            return Ok(());
        }
        let display = display(&blocking);
        self.debug.emit(&format!(
            "decision: open {action_type} request(s) {} already target {what}; refusing to file",
            blocking.join(", ")
        ));
        Err(GeectlError::new(
            ErrorKind::AlreadyExists,
            format!(
                "an open {action_type} request already targets {display}; not filing a duplicate"
            ),
        ))
    }

    /// Refuse when an open request already matches `target` exactly.
    /// The search filters on the action type server-side; the parser
    /// re-checks the type and narrows by shape (delete target shape,
    /// incident release project) where the search cannot. `except`,
    /// when set, is the request the refile flow is about to
    /// supersede: it is open by definition and does not block.
    /// `what` names the target in the refusal, e.g.
    /// `home:alice:branches:foo/foo`. A declined request is closed
    /// and does not block — only `new`/`review` requests are in the
    /// search.
    fn check_no_open_action_request(
        &self,
        target: &ActionTarget<'_>,
        what: &str,
        except: Option<u64>,
    ) -> Result<(), GeectlError> {
        let open = self.obs.open_action_request_ids(target)?;
        self.refuse_if_open(open, what, target.action_type, except, |blocking| {
            format!("{what} ({})", blocking.join(", "))
        })
    }

    /// The [`check_no_open_action_request`] refusal over a
    /// pre-fetched search body: a multi-action filing fetches the
    /// project-wide search once and narrows per action by shape
    /// instead of re-issuing the identical search per action. The
    /// refusal names the matched family member — the open request's
    /// target package — not the filing target, so a filing refused
    /// on `foo.19707` says so instead of repeating `foo`.
    fn check_no_open_action_request_in_body(
        &self,
        body: &str,
        target: &ActionTarget<'_>,
        what: &str,
        except: Option<u64>,
    ) -> Result<(), GeectlError> {
        let open = parse_request_ids_with_targets(body, target.action_type, target.shape)
            .ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "unexpected OBS search response for {} requests",
                        target.action_type
                    ),
                )
            })?;
        // The refusal names the matched family member — the open
        // request's target package — not the filing target, so a
        // filing refused on `foo.19707` says so instead of
        // repeating `foo`. The display is resolved from the
        // pre-fetched pairs by id, after the shared filter drops
        // the exempted refile id.
        let ids: Vec<String> = open.iter().map(|(id, _)| id.clone()).collect();
        self.refuse_if_open(ids, what, target.action_type, except, |blocking| {
            blocking
                .iter()
                .map(|id| match open.iter().find(|(oid, _)| oid == id) {
                    Some((_, Some(package))) => {
                        format!("{}/{} ({})", target.target_project, package, id)
                    }
                    _ => format!("{what} ({id})"),
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
    }

    /// The shared refile flow: file first, then supersede the old
    /// request pointing at the new one, so `superseded_by` always
    /// names a request that exists. `file` is the filing step (with
    /// the old request exempted from the auto-supersede); `kind`
    /// names the request type in messages ("maintenance incident").
    /// The old id joins the filed request's superseded list last,
    /// after any auto-superseded ids — unless a concurrent filing
    /// already closed it, in which case it is skipped and joins
    /// nothing. If superseding fails after the
    /// new request is filed, the error names the new id: the old
    /// request is still open and the new one unlinked, and the caller
    /// finishes the supersede manually. A half-done refile passing
    /// silently is a failed refile that reads as a success.
    fn refile_with<F>(
        &self,
        file: F,
        old_id: &str,
        kind: &str,
    ) -> Result<Option<FiledMaintenanceIncident>, GeectlError>
    where
        F: FnOnce(Option<u64>) -> Result<Option<FiledMaintenanceIncident>, GeectlError>,
    {
        let old = validate_request_id(old_id)?;
        let filed = file(Some(old))?;
        let Some(mut filed) = filed else {
            if !self.dry_run.enabled() {
                return Err(GeectlError::new(
                    ErrorKind::InternalError,
                    "filing in live mode returned no request id",
                ));
            }
            self.dry_run.note(&format!(
                "would: supersede {kind} request {old} with the new request (unverified: dry-run does not check the old request is open for this target)"
            ));
            return Ok(None);
        };
        // The shared supersede: an old request a concurrent
        // filing already closed is skipped, not failed — a
        // maintenance refile converges the way a submit refile
        // does — and a failure names the new id and the ids still
        // open. An already-closed old id appends nothing: it was
        // not superseded by this filing.
        let superseded = self.supersede_all(&[old_id.to_string()], &filed.id, kind)?;
        filed.superseded.extend(superseded);
        Ok(Some(filed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Credentials;
    use crate::debug::Debug;
    use crate::error::ErrorKind;
    use crate::obs::test_support::{
        basic_credentials, payload, run_test_in_subprocess, warnings_search_url,
        with_factory_meta_recording_target, with_filing_spec_versions, FakeHttp,
        FILING_CHANGES_BASE, FILING_CHANGES_NEW, FILING_CHANGES_NEW_DEP,
    };
    use crate::url::build_url;
    use std::cell::Cell;

    fn payload_with_cve() -> SrPayload {
        SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            "Update foo to 2.0: fix CVE-2026-12345",
            "-------------------------------------------------------------------\nFri Nov 20 07:00:00 UTC 2026 - Tomáš Chvátal <tomas.chvatal@gmail.com>\n\n- CVE-2026-12345: fix the overflow (bsc#1234567)\n",
            &[CveId::parse("CVE-2026-12345").unwrap()],
        )
        .unwrap()
    }

    #[test]
    fn validate_xml_rejects_a_non_submit_action() {
        // A future `to_xml` edit that changes the action type must
        // fail at payload build time, not at the API.
        let xml = payload().to_xml();
        assert!(validate_sr_xml(&xml).is_ok());
        let delete = xml.replace("<action type=\"submit\">", "<action type=\"delete\">");
        let err = validate_sr_xml(&delete).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("type=\"submit\""), "{}", err.context);
        // Either quote style counts: a single-quoted submit passes.
        let single = xml.replace("<action type=\"submit\">", "<action type='submit'>");
        assert!(validate_sr_xml(&single).is_ok());
    }

    #[test]
    fn cleanup_refused_from_a_non_home_source() {
        // Filing a devel source with the default cleanup deleted
        // the package on accept: cleanup applies to home projects
        // only, so filing the same payload is refused, naming the
        // source and the rule — on the file path, before anything
        // is read or filed.
        let payload = SrPayload::new(
            "devel:tools",
            "geectl",
            "openSUSE:Factory",
            "geectl",
            "Update geectl to 0.3.0",
            "- Update to version 0.3.0.\n",
            &[],
        )
        .unwrap();
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let err = filing.file(&payload).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("devel:tools"),
            "refusal names the source project: {}",
            err.context
        );
        assert!(
            err.context.contains("home"),
            "refusal states the home-only rule: {}",
            err.context
        );
        assert!(
            err.context.contains("--without-cleanup"),
            "refusal names the opt-out: {}",
            err.context
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn cleanup_allowed_from_a_home_source() {
        // The home case is unchanged: a branch source still
        // carries the default cleanup.
        let payload = SrPayload::new(
            "home:alice:branches:devel:tools",
            "geectl",
            "devel:tools",
            "geectl",
            "Update geectl to 0.3.0",
            "- Update to version 0.3.0.\n",
            &[],
        )
        .unwrap();
        assert_eq!(payload.source_update(), SourceUpdate::Cleanup);
    }

    #[test]
    fn cleanup_refused_from_a_non_home_source_on_the_forward_path() {
        // The forward filing carries the same guard: a forward
        // from a devel project must opt out, as the forward call
        // sites already do with `without_cleanup`.
        let payload = SrPayload::new_forward(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            &ForwardLine::for_request(1, "alice").with_body(""),
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let err = filing.file_forward(&payload).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("devel:languages:python"),
            "{}",
            err.context
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn dedup_policy_table_pins_every_action() {
        // One row per caller of the shared filing path: the table
        // is the single place that says what filing does about an
        // already-open request for the same hop. Submit is the only
        // caller that files over a foreign duplicate — it names it
        // after filing; Forward refuses a foreign duplicate before
        // filing. Both rows run the post-create sweep, and both are
        // read in production: the forward pre-create check runs on
        // the Forward row's foreign arm, and the sweep reports on
        // the row's foreign arm too.
        assert_eq!(
            dedup_policy_for(DedupAction::Submit),
            DedupPolicy {
                foreign: ForeignDedup::Name,
                sweep: true,
            }
        );
        assert_eq!(
            dedup_policy_for(DedupAction::Forward),
            DedupPolicy {
                foreign: ForeignDedup::Refuse,
                sweep: true,
            }
        );
    }

    #[test]
    fn file_forward_live_refuses_non_home_cleanup_before_any_read() {
        // The scope check runs before the open-forward guard
        // search: a live forward from a non-home source with the
        // default cleanup is refused without reading anything.
        let payload = SrPayload::new_forward(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            &ForwardLine::for_request(1, "alice").with_body(""),
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file_forward(&payload).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("devel:languages:python"),
            "{}",
            err.context
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn scmsync_fed_target_refused_on_file() {
        // A scmsync-fed target takes no submit requests: the
        // target project meta carries <scmsync>, so the live
        // filing is refused naming the target and its scmsync
        // URL — before the freshness check and the filing POST.
        let payload = SrPayload::new(
            "home:alice:branches:devel:tools",
            "foo",
            "openSUSE:Backports:SLE-16.0",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/_meta",
            "<project name=\"openSUSE:Backports:SLE-16.0\"><title>Community packages for SLE-16.0</title><scmsync>https://src.opensuse.org/products/PackageHub#leap-16.0</scmsync></project>",
        );
        let http = http.with_get(
            &warnings_search_url("openSUSE:Backports:SLE-16.0", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ScmsyncFedTarget);
        assert_eq!(err.exit_code(), 42);
        assert!(
            err.context.contains("openSUSE:Backports:SLE-16.0"),
            "refusal names the target: {}",
            err.context
        );
        assert!(
            err.context
                .contains("https://src.opensuse.org/products/PackageHub#leap-16.0"),
            "refusal names the scmsync URL: {}",
            err.context
        );
        assert!(http.post_calls().is_empty());
        assert!(
            http.get_calls().iter().any(|(url, authed)| url
                .ends_with("/source/openSUSE:Backports:SLE-16.0/_meta")
                && *authed),
            "the target meta is read authenticated: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn scmsync_fed_target_dry_run_plans_without_refusing() {
        // The guard runs live-only, like the freshness check: a
        // dry-run plan still prints "would file" for a filing the
        // live check would refuse, and reads nothing.
        let payload = SrPayload::new(
            "home:alice:branches:devel:tools",
            "foo",
            "openSUSE:Backports:SLE-16.0",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let http = FakeHttp::new();
        let http = http.with_get(
            &warnings_search_url("openSUSE:Backports:SLE-16.0", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = http.with_get_error(
            "https://api.opensuse.org/source/home:alice:branches:devel:tools/foo",
            ErrorKind::NotFound,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        assert!(filing.file(&payload).unwrap().is_none());
        assert!(
            dry.plan()
                .iter()
                .any(|line| line.contains("would: file submit request")),
            "plan records the would-file: {:?}",
            dry.plan()
        );
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/home:alice:branches:devel:tools/foo"
                        .to_string(),
                    true
                ),
                (
                    warnings_search_url("openSUSE:Backports:SLE-16.0", "foo"),
                    true
                )
            ]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn scmsync_fed_target_refused_on_refile_and_forward() {
        // The refile and forward filings share the funnel, so the
        // guard lands there too. The refile refuses before the old
        // request is read; the live forward refuses after the
        // foreign-open-forward guard search.
        let payload = SrPayload::new(
            "home:alice:branches:devel:tools",
            "foo",
            "openSUSE:Backports:SLE-16.0",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let guard_search = {
            let search = RequestSearch::new()
                .source_projects(vec!["home:alice:branches:devel:tools".to_string()])
                .source_packages(vec!["foo".to_string()])
                .target_projects(vec!["openSUSE:Backports:SLE-16.0".to_string()])
                .target_packages(vec!["foo".to_string()])
                .types(vec!["submit".to_string()])
                .states(vec![RequestState::New, RequestState::Review]);
            build_url(
                "https://api.opensuse.org",
                &["search", "request"],
                &[("match", &search.match_expr().unwrap())],
            )
        };
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/_meta",
                "<project name=\"openSUSE:Backports:SLE-16.0\"><title>Community packages for SLE-16.0</title><scmsync>https://src.opensuse.org/products/PackageHub#leap-16.0</scmsync></project>",
            )
            .with_get(&guard_search, "<collection matches=\"0\"></collection>");
        let http = http.with_get(
            &warnings_search_url("openSUSE:Backports:SLE-16.0", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.refile(&payload, "42").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ScmsyncFedTarget);
        let forward = SrPayload::new_forward(
            "home:alice:branches:devel:tools",
            "foo",
            "openSUSE:Backports:SLE-16.0",
            "foo",
            &ForwardLine::for_request(1, "alice").with_body("Update foo to 2.0"),
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let err = filing.file_forward(&forward).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ScmsyncFedTarget);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn scmsync_free_target_files() {
        // A target project with no <scmsync> files as before:
        // the guard reads the meta and passes, then the open
        // search runs and the filing POST lands.
        let payload = SrPayload::new(
            "home:alice:branches:devel:tools",
            "foo",
            "devel:tools",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target(
                "home:alice:branches:devel:tools",
                "foo",
                "devel:tools",
                "foo",
            )
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:alice:branches:devel:tools",
            "foo",
            "2.0",
            "devel:tools",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:tools/_meta",
            "<project name=\"devel:tools\"><title>Devel tools</title></project>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // The Factory record read ran first — the target-meta
        // check is skipped for a home source — then the scmsync
        // guard read the target project meta, then the
        // version-guard spec reads, then the open-request search,
        // then the filing POST.
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 7);
        assert_eq!(
            http.get_calls()[0],
            (
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                true
            )
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn scmsync_target_unreadable_proceeds() {
        // A meta read that fails proceeds: the filing POST
        // produces the authoritative error, and an unreadable
        // target never blocks a filing the server would accept.
        // No canned meta here, so the read is a transport error.
        let payload = SrPayload::new(
            "home:alice:branches:devel:tools",
            "foo",
            "devel:tools",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target(
                "home:alice:branches:devel:tools",
                "foo",
                "devel:tools",
                "foo",
            )
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:alice:branches:devel:tools",
            "foo",
            "2.0",
            "devel:tools",
            "foo",
            "1.0",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn scmsync_target_failed_meta_read_proceeds_and_logs() {
        // A meta read that fails for any reason but a 404 proceeds —
        // the filing POST produces the authoritative error — but the
        // failure is logged, not swallowed silently.
        let payload = SrPayload::new(
            "home:alice:branches:devel:tools",
            "foo",
            "devel:tools",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let (debug, lines) = Debug::captured(true, false);
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target(
                "home:alice:branches:devel:tools",
                "foo",
                "devel:tools",
                "foo",
            )
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:alice:branches:devel:tools",
            "foo",
            "2.0",
            "devel:tools",
            "foo",
            "1.0",
        )
        .with_get_error(
            "https://api.opensuse.org/source/devel:tools/_meta",
            ErrorKind::NetworkError,
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_debug(debug);
        assert_eq!(
            filing.file(&payload).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert!(
            got.iter()
                .any(|line| line.contains("proceeding without the scmsync guard for devel:tools")),
            "the failed read is logged: {got:?}"
        );
    }

    #[test]
    fn scmsync_target_missing_meta_read_proceeds_silently() {
        // A 404 on the target meta — a missing target, a hidden
        // project — is the expected no-scmsync case: the filing
        // proceeds with no debug line for the guard.
        let payload = SrPayload::new(
            "home:alice:branches:devel:tools",
            "foo",
            "devel:tools",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let (debug, lines) = Debug::captured(true, false);
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target(
                "home:alice:branches:devel:tools",
                "foo",
                "devel:tools",
                "foo",
            )
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:alice:branches:devel:tools",
            "foo",
            "2.0",
            "devel:tools",
            "foo",
            "1.0",
        )
        .with_get_error(
            "https://api.opensuse.org/source/devel:tools/_meta",
            ErrorKind::NotFound,
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_debug(debug);
        assert!(filing.file(&payload).unwrap().is_some());
        assert_eq!(http.post_calls().len(), 1);
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert!(
            !got.iter().any(|line| line.contains("scmsync guard")),
            "a 404 logs nothing for the guard: {got:?}"
        );
    }

    #[test]
    fn scmsync_target_check_off_without_credentials() {
        // With no credentials configured the check is off: a
        // credential-less dry-run plan reads nothing.
        let payload = SrPayload::new(
            "home:alice:branches:devel:tools",
            "foo",
            "devel:tools",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, Credentials::None).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        assert!(filing.file(&payload).unwrap().is_none());
        assert!(http.get_calls().is_empty());
    }

    #[test]
    fn scmsync_target_check_off_without_credentials_live() {
        // The live twin of the dry-run check-off test: without
        // credentials the filing fails closed on the devel-record
        // verification, before the scmsync guard and the version
        // guard ever run — the Factory-record arm fails closed in
        // live mode without credentials, like the target-meta arm
        // (see [`check_factory_record`]). The scmsync guard's
        // target-meta read is still skipped: the filing never
        // reaches it, and never files a POST. A dry-run test
        // cannot reach the guard at all: the dry-run branch
        // returns first.
        let payload = SrPayload::new(
            "home:alice:branches:devel:tools",
            "foo",
            "devel:tools",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        // No spec stubs: the filing fails closed before the
        // version guard runs, so no spec read happens.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, Credentials::None).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.context
                .contains("verifying the devel record requires OBS credentials"),
            "{}",
            err.context
        );
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.ends_with("/source/devel:tools/_meta")),
            "the guard's target-meta read is skipped: {:?}",
            http.get_calls()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn scmsync_blank_value_is_no_scmsync() {
        // A blank <scmsync> value counts as none, like the
        // branch-side rule: the filing proceeds.
        let payload = SrPayload::new(
            "home:alice:branches:devel:tools",
            "foo",
            "devel:tools",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target(
                "home:alice:branches:devel:tools",
                "foo",
                "devel:tools",
                "foo",
            )
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:alice:branches:devel:tools",
            "foo",
            "2.0",
            "devel:tools",
            "foo",
            "1.0",
        )
            .with_get(
                "https://api.opensuse.org/source/devel:tools/_meta",
                "<project name=\"devel:tools\"><title>Devel tools</title><scmsync>   </scmsync></project>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn cleanup_refused_from_a_non_home_source_on_the_refile_path() {
        // The refile filing carries the same guard: the default
        // cleanup lives on refile too, so the refusal must land
        // there before the old request is read or superseded.
        let payload = SrPayload::new(
            "devel:tools",
            "geectl",
            "devel:tools",
            "geectl",
            "Update geectl to 0.3.0",
            "- Update to version 0.3.0.\n",
            &[],
        )
        .unwrap();
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let err = filing.refile(&payload, "42").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("devel:tools"), "{}", err.context);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn without_cleanup_allows_a_non_home_source() {
        // The opt-out is the route for a non-home source: a
        // devel -> Factory filing keeps the devel package. The
        // check runs at filing, not construction, so the payload
        // builds with the default and opts out after — the
        // forward call sites already build this way.
        let payload = SrPayload::new(
            "devel:tools",
            "geectl",
            "openSUSE:Factory",
            "geectl",
            "Update geectl to 0.3.0",
            "- Update to version 0.3.0.\n",
            &[],
        )
        .unwrap()
        .without_cleanup();
        assert_eq!(payload.source_update(), SourceUpdate::Update);
        assert!(payload.validate_semantics().is_ok());
        assert!(payload.check_cleanup_scope().is_ok());
    }

    #[test]
    fn source_update_values_are_the_server_values() {
        assert_eq!(SourceUpdate::default(), SourceUpdate::Cleanup);
        assert_eq!(SourceUpdate::Cleanup.as_str(), "cleanup");
        assert_eq!(SourceUpdate::Update.as_str(), "update");
        assert_eq!(SourceUpdate::NoUpdate.as_str(), "noupdate");
    }

    #[test]
    fn new_payload_defaults_to_cleanup() {
        assert_eq!(payload().source_update, SourceUpdate::Cleanup);
        assert!(payload()
            .to_xml()
            .contains("<options><sourceupdate>cleanup</sourceupdate></options>"));
        assert!(payload().validate_xml().is_ok());
    }

    #[test]
    fn without_cleanup_keeps_the_branch() {
        // No `<options>` element at all: the test payload's source
        // (`home:scarabeus_iv`) is not a branch project for its
        // target, so the server stores no value and keeps the
        // source — and an explicit
        // `<sourceupdate>update</sourceupdate>` would 403 for a
        // filer who does not maintain the source package (#738).
        // The branch is still kept: the server updates it to the
        // accepted state instead of deleting it.
        let xml = payload().without_cleanup().to_xml();
        assert!(!xml.contains("<options>"));
        assert!(!xml.contains("sourceupdate"));
        assert!(!xml.contains("cleanup"));
        assert!(payload().without_cleanup().validate_xml().is_ok());
    }

    /// A payload filed from a branch project for its target: the
    /// source is `home:<user>:branches:<target>`.
    fn branch_payload(source_project: &str, target_project: &str) -> SrPayload {
        SrPayload::new(
            source_project,
            "foo",
            target_project,
            "foo",
            "Update foo to 2.0",
            "-------------------------------------------------------------------\nFri Nov 20 07:00:00 UTC 2026 - Tomáš Chvátal <tomas.chvatal@gmail.com>\n\n- Update to version 2.0.\n",
            &[],
        )
        .unwrap()
        .without_cleanup()
    }

    #[test]
    fn without_cleanup_from_own_branch_project_files_explicit_update() {
        // The server backfills `cleanup` for an omitted value when
        // the source is the filer's branch project for the target,
        // which would delete the branch on accept — the exact
        // outcome `--without-cleanup` exists to prevent. The
        // explicit `update` blocks the backfill, and it is safe
        // there: the filer maintains their own branch (#738).
        let xml = branch_payload("home:alice:branches:devel:example", "devel:example")
            .to_xml_for_filer(Some("alice"));
        assert!(xml.contains("<options><sourceupdate>update</sourceupdate></options>"));
        assert!(!xml.contains("cleanup"));
        assert!(
            branch_payload("home:alice:branches:devel:example", "devel:example")
                .validate_xml()
                .is_ok()
        );
    }

    #[test]
    fn without_cleanup_from_another_users_branch_project_omits_options() {
        // The backfill only fires for the filer's own branch
        // project: filing from someone else's branch is never
        // backfilled, so the omission is safe there — and it is
        // what avoids the #738 403 for a filer who does not
        // maintain that branch package.
        let xml = branch_payload("home:bob:branches:devel:example", "devel:example")
            .to_xml_for_filer(Some("alice"));
        assert!(!xml.contains("<options>"));
        assert!(!xml.contains("sourceupdate"));
    }

    #[test]
    fn without_cleanup_from_branch_project_without_a_known_filer_keeps_explicit_update() {
        // With no login known the rendering fails closed toward
        // keeping the branch: the source may be the filer's own,
        // and an omitted value there would be backfilled to
        // `cleanup`.
        let xml = branch_payload("home:alice:branches:devel:example", "devel:example").to_xml();
        assert!(xml.contains("<options><sourceupdate>update</sourceupdate></options>"));
    }

    #[test]
    fn without_cleanup_from_branch_of_another_project_omits_options() {
        // A branch of a different project is not a branch project
        // for this target: the server backfills only for the
        // filer's branch project for the target itself.
        let xml = branch_payload("home:alice:branches:devel:other", "devel:example")
            .to_xml_for_filer(Some("alice"));
        assert!(!xml.contains("<options>"));
        assert!(!xml.contains("sourceupdate"));
    }

    #[test]
    fn validate_sr_xml_ignores_sourceupdate_text_in_the_description() {
        // A description literally containing `<sourceupdate>` is
        // not a second element: the count and the value read scope
        // to the action block.
        let xml = "<request>\n  <action type=\"submit\">\n    <source project=\"home:alice\" package=\"foo\" />\n    <target project=\"devel:example\" package=\"foo\" />\n    <options><sourceupdate>update</sourceupdate></options>\n  </action>\n  <description>See <sourceupdate>cleanup</sourceupdate> for the old behaviour</description>\n</request>";
        assert!(validate_sr_xml(xml).is_ok());
        // The same text with no options element at all: the
        // description's value must not read as an unknown
        // sourceupdate either.
        let xml = "<request>\n  <action type=\"submit\">\n    <source project=\"home:alice\" package=\"foo\" />\n    <target project=\"devel:example\" package=\"foo\" />\n  </action>\n  <description>See <sourceupdate>wipe</sourceupdate> for the old behaviour</description>\n</request>";
        assert!(validate_sr_xml(xml).is_ok());
    }

    #[test]
    fn validate_sr_xml_accepts_a_missing_sourceupdate() {
        // `Update` renders no `<options>` element from a source
        // that is not the filer's branch project for the target,
        // so the validation must accept XML without one (#738).
        let xml = payload().without_cleanup().to_xml();
        assert!(!xml.contains("<sourceupdate>"));
        assert!(validate_sr_xml(&xml).is_ok());
    }

    #[test]
    fn validate_sr_xml_refuses_a_duplicated_sourceupdate() {
        let xml = "<request>\n  <action type=\"submit\">\n    <source project=\"home:alice\" package=\"foo\" />\n    <target project=\"devel:example\" package=\"foo\" />\n    <options><sourceupdate>cleanup</sourceupdate><sourceupdate>update</sourceupdate></options>\n  </action>\n  <description>Update foo to 2.0</description>\n</request>";
        let err = validate_sr_xml(xml).unwrap_err();
        assert!(err.context.contains("duplicated"), "{}", err.context);
    }

    #[test]
    fn validate_sr_xml_refuses_an_unknown_sourceupdate() {
        let xml = "<request>\n  <action type=\"submit\">\n    <source project=\"home:alice\" package=\"foo\" />\n    <target project=\"devel:example\" package=\"foo\" />\n    <options><sourceupdate>wipe</sourceupdate></options>\n  </action>\n  <description>Update foo to 2.0</description>\n</request>";
        let err = validate_sr_xml(xml).unwrap_err();
        assert!(err.context.contains("unknown"), "{}", err.context);
    }

    #[test]
    fn payload_fields_are_read_through_accessors() {
        let payload = payload();
        assert_eq!(payload.source_project(), "home:scarabeus_iv");
        assert_eq!(payload.source_package(), "foo");
        assert_eq!(payload.target_project(), "devel:languages:python");
        assert_eq!(payload.target_package(), "foo");
        assert_eq!(payload.description(), "Update foo to 2.0");
        assert!(payload.changes_entry().contains("Update to version 2.0."));
        assert!(payload.cves().is_empty());
        assert_eq!(payload.source_update(), SourceUpdate::Cleanup);
    }

    #[test]
    fn validate_semantics_accepts_a_valid_payload() {
        assert!(payload().validate_semantics().is_ok());
        assert!(payload_with_cve().validate_semantics().is_ok());
    }

    #[test]
    fn description_lengths_refuse_overlong_prose() {
        // The cap is on the headline (the first line): 161
        // characters is one over the cap, 160 passes.
        let err = SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &"x".repeat(161),
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("headline has 161 characters"),
            "{}",
            err.context
        );
        assert!(SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &"x".repeat(160),
            "- Update to version 2.0.\n",
            &[],
        )
        .is_ok());
    }

    #[test]
    fn description_lengths_refuse_an_overlong_list_line() {
        // A `- ` line counts with its prefix: 101 characters is
        // one over the cap, 100 passes.
        let over = format!("- {}", "x".repeat(99));
        assert_eq!(over.chars().count(), 101);
        let err = SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &format!("Update foo to 2.0\n{over}"),
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("101-character \"- \" line"),
            "{}",
            err.context
        );
        let at_cap = format!("- {}", "x".repeat(98));
        assert_eq!(at_cap.chars().count(), 100);
        assert!(SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &format!("Update foo to 2.0\n{at_cap}"),
            "- Update to version 2.0.\n",
            &[],
        )
        .is_ok());
    }

    #[test]
    fn description_lengths_indented_list_line_counts_towards_the_list_cap() {
        // A `- ` line with a leading space is still a list line:
        // an interior overlong bullet cannot dodge the 100-character
        // cap with one leading space, and a padded line at the cap
        // still passes.
        let over = format!(" - {}", "x".repeat(99));
        let err = SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &format!("Update foo to 2.0\n{over}"),
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("101-character \"- \" line"),
            "{}",
            err.context
        );
        let at_cap = format!(" - {}", "x".repeat(98));
        assert!(SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &format!("Update foo to 2.0\n{at_cap}"),
            "- Update to version 2.0.\n",
            &[],
        )
        .is_ok());
    }

    #[test]
    fn description_lengths_refuse_an_overlong_total() {
        // Ten 100-character list lines under a short headline: the
        // prose and every list line are within their caps, only the
        // 1000-character total is over — and exactly 1000 passes.
        let line = format!("- {}", "x".repeat(98));
        let lines = [line.as_str(); 10].join("\n");
        let text = format!("Update foo to 2.0\n{lines}");
        assert!(text.chars().count() > 1000);
        let err = SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &text,
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("1000-character"), "{}", err.context);
        let mut lines = [line.as_str(); 9].join("\n");
        lines.push('\n');
        lines.push_str(&format!("- {}", "x".repeat(71)));
        let text = format!("Update foo to 2.0\n{lines}");
        assert_eq!(text.chars().count(), 1000);
        assert!(SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &text,
            "- Update to version 2.0.\n",
            &[],
        )
        .is_ok());
    }

    #[test]
    fn description_lengths_forward_wrapper_is_not_counted() {
        // The forwarding line is geectl's own framing, not the
        // headline: a forward of a 120-character headline — the
        // guide's house length — stays fileable, while a forward
        // of a 161-character headline is refused on the headline.
        let headline = "x".repeat(120);
        assert!(SrPayload::new_forward(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            &ForwardLine::for_request(42, "alice").with_body(&headline),
            "Update foo to 2.0",
            &[],
        )
        .is_ok());
        let headline = "x".repeat(161);
        let err = SrPayload::new_forward(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            &ForwardLine::for_request(42, "alice").with_body(&headline),
            "Update foo to 2.0",
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("headline has 161 characters"),
            "{}",
            err.context
        );
    }

    #[test]
    fn description_lengths_forward_body_opening_on_blanks_measures_the_headline() {
        // A forwarded body can open with blank lines: the strip
        // after geectl's framing line must drop all of them, so
        // the headline is the first non-empty line — the 160 cap
        // is measured on the real headline, not passed on an
        // empty first line. Three blanks here: the old single
        // strip left lines[0] empty and the 161-character
        // headline sailed through.
        let headline = "x".repeat(120);
        assert!(SrPayload::new_forward(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            &ForwardLine::for_request(42, "alice").with_body(&format!("\n\n{headline}")),
            "Update foo to 2.0",
            &[],
        )
        .is_ok());
        let headline = "x".repeat(161);
        let err = SrPayload::new_forward(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            &ForwardLine::for_request(42, "alice").with_body(&format!("\n\n{headline}")),
            "Update foo to 2.0",
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("headline has 161 characters"),
            "{}",
            err.context
        );
    }

    #[test]
    fn description_lengths_gitea_forward_wrapper_is_not_counted() {
        // The Gitea forwarding line is geectl's own framing, like
        // the OBS one: a forward of a 120-character headline — the
        // guide's house length — stays fileable, while a forward of
        // a 161-character headline is refused on the headline.
        let headline = "x".repeat(120);
        assert!(SrPayload::new_forward(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            &ForwardLine::for_gitea_pull_request("pool", "systemd", 7, "scarabeus_iv")
                .with_body(&headline),
            "Update foo to 2.0",
            &[],
        )
        .is_ok());
        let headline = "x".repeat(161);
        let err = SrPayload::new_forward(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            &ForwardLine::for_gitea_pull_request("pool", "systemd", 7, "scarabeus_iv")
                .with_body(&headline),
            "Update foo to 2.0",
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("headline has 161 characters"),
            "{}",
            err.context
        );
    }

    #[test]
    fn description_lengths_malformed_gitea_owner_is_not_a_forward_line() {
        // The Gitea owner carries no `#`: a line with one in the
        // owner is not geectl's framing, so it is not stripped — it
        // stays the headline, and the long second line is body text
        // under the total only. Had the line been recognised, the
        // 161-character second line would be the headline and
        // refused.
        let headline = "x".repeat(161);
        assert!(validate_forwarded_description_lengths(
            &format!("Forwarded Gitea pull request a#b/c#1 from mallory\n\n{headline}"),
            "SR description",
        )
        .is_ok());
    }

    #[test]
    fn description_lengths_spoofed_forward_line_counts_in_full() {
        // A direct filing carries the caller's text: a first line
        // that merely looks like a forwarding line is not geectl's,
        // so it is the headline and is capped like one — prefixing
        // a fake line cannot smuggle a headline past the cap. The
        // fake OBS line here is 166 characters and the fake Gitea
        // line 169: had either been stripped, the 140-character
        // second line would be the headline and pass.
        let err = SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &format!(
                "Forwarded request #1 from {}\n\n{}",
                "x".repeat(140),
                "y".repeat(140)
            ),
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("headline has 166 characters"),
            "{}",
            err.context
        );
        let err = SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &format!(
                "Forwarded Gitea pull request pool/systemd#7 from {}\n\n{}",
                "x".repeat(120),
                "y".repeat(140)
            ),
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("headline has 169 characters"),
            "{}",
            err.context
        );
    }

    #[test]
    fn description_lengths_forward_of_forward_inner_wrapper_counts_as_prose() {
        // The strip removes geectl's own built line once: a
        // double forward's inner wrapper line is caller text, so
        // it counts as prose — it is the headline, capped at 160.
        // A short inner line passes with the real headline as
        // body text; an overlong inner line is refused as the
        // headline. This pins the contract so it cannot silently
        // flip to stripping both lines.
        let headline = "x".repeat(120);
        assert!(SrPayload::new_forward(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            &ForwardLine::for_request(42, "alice")
                .with_body(&format!("Forwarded request #41 from bob\n\n{headline}")),
            "Update foo to 2.0",
            &[],
        )
        .is_ok());
        let err = SrPayload::new_forward(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            &ForwardLine::for_request(42, "alice").with_body(&format!(
                "Forwarded request #41 from {}\n\n{}",
                "x".repeat(140),
                "y".repeat(120)
            )),
            "Update foo to 2.0",
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("headline has 167 characters"),
            "{}",
            err.context
        );
    }

    #[test]
    fn description_lengths_count_characters_not_bytes() {
        // Lengths count characters: 160 multibyte characters pass,
        // 161 do not.
        assert!(SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &"ü".repeat(160),
            "- Update to version 2.0.\n",
            &[],
        )
        .is_ok());
        assert!(SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &"ü".repeat(161),
            "- Update to version 2.0.\n",
            &[],
        )
        .is_err());
    }

    #[test]
    fn description_lengths_count_graphemes_not_scalar_values() {
        // Lengths count grapheme clusters, what a reviewer sees:
        // `e` + combining acute is one grapheme but two scalar
        // values, so 160 of them pass and 161 do not — counting
        // scalars would refuse the 160.
        let headline = "e\u{301}".repeat(160);
        assert!(SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &headline,
            "- Update to version 2.0.\n",
            &[],
        )
        .is_ok());
        let headline = "e\u{301}".repeat(161);
        let err = SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &headline,
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("headline has 161 characters"),
            "{}",
            err.context
        );
    }

    #[test]
    fn description_lengths_count_zwj_emoji_as_one_grapheme() {
        // A ZWJ emoji sequence is one grapheme but several scalar
        // values: 160 of them pass the headline cap, 161 do not.
        let headline = "\u{1F469}\u{200D}\u{1F4BB}".repeat(160);
        assert!(SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &headline,
            "- Update to version 2.0.\n",
            &[],
        )
        .is_ok());
        assert!(SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &"\u{1F469}\u{200D}\u{1F4BB}".repeat(161),
            "- Update to version 2.0.\n",
            &[],
        )
        .is_err());
    }

    #[test]
    fn description_lengths_headline_plus_sentence_stays_fileable() {
        // The cap is on the one headline, not on all prose
        // together: a house-style headline plus one short sentence
        // stays fileable, even though the two lines together are
        // over 160 characters.
        let text = format!("{}\n\n{}", "x".repeat(120), "y".repeat(50));
        assert!(SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            &text,
            "- Update to version 2.0.\n",
            &[],
        )
        .is_ok());
    }

    #[test]
    fn new_forward_and_new_both_accept_a_factory_target() {
        // A Factory target passes construction from either
        // constructor: the recorded-devel rule is verified live
        // on the filing path, not at construction.
        let forward = SrPayload::new_forward(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            &ForwardLine::for_request(42, "alice").with_body("Update foo to 2.0"),
            "Update foo to 2.0",
            &[],
        )
        .unwrap();
        assert!(forward.validate_semantics().is_ok());
        assert!(forward.validate_xml().is_ok());
        // The direct constructor accepts the same target at
        // construction too; the filing path verifies the
        // recorded devel live.
        assert!(SrPayload::new(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            "Forwarded request #42 from alice\n\nUpdate foo to 2.0",
            "Update foo to 2.0",
            &[],
        )
        .is_ok());
        // A forward payload still validates names and text.
        assert!(SrPayload::new_forward(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo/bar",
            &ForwardLine::for_request(42, "alice").with_body("Update foo to 2.0"),
            "Update foo to 2.0",
            &[],
        )
        .is_err());
    }
    #[test]
    fn noupdate_renders_and_validates() {
        let mut p = payload();
        p.source_update = SourceUpdate::NoUpdate;
        assert!(p
            .to_xml()
            .contains("<options><sourceupdate>noupdate</sourceupdate></options>"));
        assert!(p.validate_xml().is_ok());
    }

    #[test]
    fn sourceupdate_value_extracts_and_rejects() {
        assert_eq!(sourceupdate_value(&payload().to_xml()), Some("cleanup"));
        assert_eq!(sourceupdate_value("<request></request>"), None);
        // Two values is not a value.
        assert_eq!(
            sourceupdate_value(
                "<options><sourceupdate>cleanup</sourceupdate><sourceupdate>update</sourceupdate></options>"
            ),
            None
        );
        // An unknown value extracts, so the caller can refuse it.
        assert_eq!(
            sourceupdate_value("<options><sourceupdate>wipe</sourceupdate></options>"),
            Some("wipe")
        );
    }

    #[test]
    fn new_rejects_invalid_names_and_empty_text() {
        assert!(SrPayload::new(
            "home:scarabeus_iv",
            "foo/bar",
            "devel:languages:python",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .is_err());
        assert!(SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            "   ",
            "- Update to version 2.0.\n",
            &[],
        )
        .is_err());
        assert!(SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            "Update foo to 2.0",
            "  ",
            &[],
        )
        .is_err());
    }

    #[test]
    fn new_accepts_factory_as_target() {
        // Construction does not refuse a Factory target: the rule
        // is that Factory takes submissions only from the recorded
        // devel project and package, or when the target records no
        // devel project at all, and that needs a live read of
        // the target package meta, so the filing path checks it.
        assert!(SrPayload::new(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .is_ok());
    }

    #[test]
    fn new_rejects_unicode_names() {
        // OBS names are ASCII-only; a unicode package name is rejected
        // at payload build time, not at the API.
        assert!(SrPayload::new(
            "home:scarabeus_iv",
            "föö",
            "devel:languages:python",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .is_err());
    }

    #[test]
    fn check_well_formed_accepts_generated_xml() {
        assert!(check_well_formed(&payload().to_xml(), SUBMIT_REQUIRED_PATHS).is_ok());
    }

    #[test]
    fn check_well_formed_rejects_mismatched_tags() {
        assert!(check_well_formed("<request><action></request>", SUBMIT_REQUIRED_PATHS).is_err());
        assert!(check_well_formed("<request><action>", SUBMIT_REQUIRED_PATHS).is_err());
        assert!(check_well_formed(
            "<request></request><request></request>",
            SUBMIT_REQUIRED_PATHS
        )
        .is_err());
        assert!(check_well_formed("", SUBMIT_REQUIRED_PATHS).is_err());
    }

    #[test]
    fn check_well_formed_rejects_missing_elements() {
        // Well-formed XML but not an SR: no action/source/target.
        assert!(check_well_formed(
            "<request><description>x</description></request>",
            SUBMIT_REQUIRED_PATHS
        )
        .is_err());
        assert!(check_well_formed(
            "<request><action><source project=\"a\" package=\"b\" /></action></request>",
            SUBMIT_REQUIRED_PATHS
        )
        .is_err());
        // Well-formed SR XML without the options block is
        // accepted now: `Update` renders no `<options>` element
        // from a non-branch source (#738).
        assert!(check_well_formed(
            "<request><action><source project=\"a\" package=\"b\" /><target project=\"c\" package=\"b\" /></action><description>x</description></request>",
            SUBMIT_REQUIRED_PATHS
        )
        .is_ok());
    }

    fn incident_payload() -> MaintenanceIncidentPayload {
        MaintenanceIncidentPayload::new(
            "home:alice:branches:OBS_Maintained:foo",
            &["foo"],
            "openSUSE:Maintenance",
            "Maintenance incident for foo",
        )
        .expect("test incident payload")
    }

    #[test]
    fn incident_with_cleanup_refused_from_a_non_home_source() {
        // The incident opt-in carries the same home-only rule:
        // a devel source is never a throwaway branch.
        let err = MaintenanceIncidentPayload::new(
            "devel:languages:python",
            &["foo"],
            "openSUSE:Maintenance",
            "Maintenance incident for foo",
        )
        .expect("test incident payload")
        .with_cleanup()
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("devel:languages:python"),
            "{}",
            err.context
        );
        assert!(err.context.contains("home"), "{}", err.context);
    }

    #[test]
    fn incident_with_cleanup_allowed_from_a_home_source() {
        let payload = incident_payload().with_cleanup().expect("cleanup");
        assert_eq!(payload.source_update(), Some(SourceUpdate::Cleanup));
    }

    #[test]
    fn maintenance_incident_to_xml_renders_one_action_per_package() {
        assert_eq!(
            incident_payload().to_xml(),
            "<request>\n  <action type=\"maintenance_incident\">\n    <source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" />\n    <target project=\"openSUSE:Maintenance\" />\n  </action>\n  <description>Maintenance incident for foo</description>\n</request>",
        );
    }

    #[test]
    fn maintenance_incident_to_xml_with_release_project_and_cleanup() {
        let payload = MaintenanceIncidentPayload::new(
            "home:alice:branches:OBS_Maintained:foo",
            &["foo", "bar"],
            "openSUSE:Maintenance",
            "Maintenance incident for foo and bar",
        )
        .expect("test incident payload")
        .with_release_project("openSUSE:Leap:15.6:Update")
        .expect("release project")
        .with_cleanup()
        .expect("cleanup");
        assert_eq!(
            payload.to_xml(),
            "<request>\n  <action type=\"maintenance_incident\">\n    <source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" />\n    <target project=\"openSUSE:Maintenance\" releaseproject=\"openSUSE:Leap:15.6:Update\" />\n    <options><sourceupdate>cleanup</sourceupdate></options>\n  </action>\n  <action type=\"maintenance_incident\">\n    <source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"bar\" />\n    <target project=\"openSUSE:Maintenance\" releaseproject=\"openSUSE:Leap:15.6:Update\" />\n    <options><sourceupdate>cleanup</sourceupdate></options>\n  </action>\n  <description>Maintenance incident for foo and bar</description>\n</request>",
        );
        assert!(payload.validate_xml().is_ok());
    }

    #[test]
    fn maintenance_incident_validation_refuses_bad_input() {
        // No source packages: a project-level incident is out of scope.
        assert!(MaintenanceIncidentPayload::new(
            "home:alice:branches:OBS_Maintained:foo",
            &[],
            "openSUSE:Maintenance",
            "Maintenance incident",
        )
        .is_err());
        // Bad names anywhere.
        assert!(MaintenanceIncidentPayload::new(
            "home:alice/bad",
            &["foo"],
            "openSUSE:Maintenance",
            "Maintenance incident",
        )
        .is_err());
        assert!(MaintenanceIncidentPayload::new(
            "home:alice:branches:OBS_Maintained:foo",
            &["foo/bar"],
            "openSUSE:Maintenance",
            "Maintenance incident",
        )
        .is_err());
        assert!(MaintenanceIncidentPayload::new(
            "home:alice:branches:OBS_Maintained:foo",
            &["foo"],
            "openSUSE:Maintenance?",
            "Maintenance incident",
        )
        .is_err());
        // Empty description.
        assert!(MaintenanceIncidentPayload::new(
            "home:alice:branches:OBS_Maintained:foo",
            &["foo"],
            "openSUSE:Maintenance",
            "   ",
        )
        .is_err());
        // Bad release project.
        assert!(incident_payload()
            .with_release_project("openSUSE:Leap/15.6")
            .is_err());
    }

    #[test]
    fn maintenance_incident_validation_refuses_duplicate_source_packages() {
        // Two identical actions would render, which the server refuses
        // (`ConflictingActions` on the incident `uniq_key`).
        assert!(MaintenanceIncidentPayload::new(
            "home:alice:branches:OBS_Maintained:foo",
            &["foo", "foo"],
            "openSUSE:Maintenance",
            "Maintenance incident",
        )
        .is_err());
    }

    #[test]
    fn maintenance_incident_xml_escapes_description() {
        let payload = MaintenanceIncidentPayload::new(
            "home:alice:branches:OBS_Maintained:foo",
            &["foo"],
            "openSUSE:Maintenance",
            "Fix foo & bar <baz>",
        )
        .expect("test incident payload");
        assert!(payload.to_xml().contains("Fix foo &amp; bar &lt;baz&gt;"));
        assert!(payload.validate_xml().is_ok());
    }

    fn plain_release_payload() -> ReleasePayload {
        ReleasePayload::new("home:alice", &["foo", "bar"], "Release foo and bar")
            .expect("test release payload")
    }

    #[test]
    fn release_to_xml_renders_one_action_per_package() {
        assert_eq!(
            plain_release_payload().to_xml(),
            "<request>\n  <action type=\"release\">\n    <source project=\"home:alice\" package=\"foo\" />\n  </action>\n  <action type=\"release\">\n    <source project=\"home:alice\" package=\"bar\" />\n  </action>\n  <description>Release foo and bar</description>\n</request>",
        );
    }

    #[test]
    fn release_to_xml_without_packages_renders_one_project_action() {
        let payload = ReleasePayload::new("home:alice", &[], "Release everything")
            .expect("test release payload");
        assert_eq!(
            payload.to_xml(),
            "<request>\n  <action type=\"release\">\n    <source project=\"home:alice\" />\n  </action>\n  <description>Release everything</description>\n</request>",
        );
        assert!(payload.validate_xml().is_ok());
    }

    #[test]
    fn release_to_xml_escapes_description() {
        let payload = ReleasePayload::new("home:alice", &["foo"], "Fix foo & bar <baz>")
            .expect("test release payload");
        assert!(payload.to_xml().contains("Fix foo &amp; bar &lt;baz&gt;"));
        assert!(payload.validate_xml().is_ok());
    }

    #[test]
    fn release_new_refuses_invalid_names_duplicates_and_empty_description() {
        assert!(ReleasePayload::new("home:alice:foo bar", &["foo"], "Release").is_err());
        assert!(ReleasePayload::new("home:alice", &["foo bar"], "Release").is_err());
        let err = ReleasePayload::new("home:alice", &["foo", "foo"], "Release").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("twice"));
        let err = ReleasePayload::new("home:alice", &["foo"], "  ").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("must not be empty"));
    }

    fn release_payload() -> MaintenanceReleasePayload {
        MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo.openSUSE_Leap_15.6_Update"],
            "openSUSE:Leap:15.6:Update",
            &[],
            "Maintenance release for foo",
        )
        .expect("test release payload")
    }

    #[test]
    fn maintenance_release_to_xml_renders_one_action_per_package() {
        assert_eq!(
            release_payload().to_xml(),
            "<request>\n  <action type=\"maintenance_release\">\n    <source project=\"openSUSE:Maintenance:1234\" package=\"foo.openSUSE_Leap_15.6_Update\" />\n    <target project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" />\n  </action>\n  <description>Maintenance release for foo</description>\n</request>",
        );
    }

    #[test]
    fn maintenance_release_to_xml_with_explicit_target_packages() {
        // Explicit targets bypass the derivation: a source with no
        // incident suffix files under the named target package.
        let payload = MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo", "bar"],
            "openSUSE:Leap:15.6:Update",
            &["foo", "bar"],
            "Maintenance release for foo and bar",
        )
        .expect("test release payload");
        assert_eq!(
            payload.to_xml(),
            "<request>\n  <action type=\"maintenance_release\">\n    <source project=\"openSUSE:Maintenance:1234\" package=\"foo\" />\n    <target project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" />\n  </action>\n  <action type=\"maintenance_release\">\n    <source project=\"openSUSE:Maintenance:1234\" package=\"bar\" />\n    <target project=\"openSUSE:Leap:15.6:Update\" package=\"bar\" />\n  </action>\n  <description>Maintenance release for foo and bar</description>\n</request>",
        );
        assert!(payload.validate_xml().is_ok());
    }

    #[test]
    fn maintenance_release_derivation_strips_only_the_incident_suffix() {
        // A dotted base keeps its dots: only the trailing incident
        // suffix goes.
        let payload = MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo.bar.openSUSE_Leap_15.6_Update"],
            "openSUSE:Leap:15.6:Update",
            &[],
            "Maintenance release for foo.bar",
        )
        .expect("test release payload");
        assert_eq!(payload.target_packages(), ["foo.bar"]);
    }

    #[test]
    fn maintenance_release_derivation_refuses_a_source_without_the_suffix() {
        // A source package with no incident suffix, and no explicit
        // target, refuses — and the error names the override.
        let err = MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo"],
            "openSUSE:Leap:15.6:Update",
            &[],
            "Maintenance release for foo",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("--target-package"),
            "error names the override: {err}"
        );
        // A suffix for another release project does not count.
        assert!(MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo.OBS_Maintained_Update"],
            "openSUSE:Leap:15.6:Update",
            &[],
            "Maintenance release for foo",
        )
        .is_err());
    }

    #[test]
    fn maintenance_release_validation_refuses_bad_input() {
        // No source packages: a project-level release is out of scope.
        assert!(MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &[],
            "openSUSE:Leap:15.6:Update",
            &[],
            "Maintenance release",
        )
        .is_err());
        // Bad names anywhere.
        assert!(MaintenanceReleasePayload::new(
            "openSUSE:Maintenance/1234",
            &["foo.openSUSE_Leap_15.6_Update"],
            "openSUSE:Leap:15.6:Update",
            &[],
            "Maintenance release",
        )
        .is_err());
        assert!(MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo?.openSUSE_Leap_15.6_Update"],
            "openSUSE:Leap:15.6:Update",
            &[],
            "Maintenance release",
        )
        .is_err());
        assert!(MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo"],
            "openSUSE:Leap:15.6:Update?",
            &["foo"],
            "Maintenance release",
        )
        .is_err());
        // Empty description.
        assert!(MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo.openSUSE_Leap_15.6_Update"],
            "openSUSE:Leap:15.6:Update",
            &[],
            "   ",
        )
        .is_err());
        // A non-empty explicit list must name one target per source.
        assert!(MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo", "bar"],
            "openSUSE:Leap:15.6:Update",
            &["foo"],
            "Maintenance release",
        )
        .is_err());
        // Bad explicit target name.
        assert!(MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo"],
            "openSUSE:Leap:15.6:Update",
            &["foo/bar"],
            "Maintenance release",
        )
        .is_err());
        // Duplicate explicit targets would collide on accept.
        assert!(MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo", "bar"],
            "openSUSE:Leap:15.6:Update",
            &["foo", "foo"],
            "Maintenance release",
        )
        .is_err());
        // Duplicate source packages would render two identical actions.
        assert!(MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &[
                "foo.openSUSE_Leap_15.6_Update",
                "foo.openSUSE_Leap_15.6_Update"
            ],
            "openSUSE:Leap:15.6:Update",
            &[],
            "Maintenance release",
        )
        .is_err());
    }

    #[test]
    fn maintenance_release_xml_escapes_description() {
        let payload = MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo.openSUSE_Leap_15.6_Update"],
            "openSUSE:Leap:15.6:Update",
            &[],
            "Fix foo & bar <baz>",
        )
        .expect("test release payload");
        assert!(payload.to_xml().contains("Fix foo &amp; bar &lt;baz&gt;"));
        assert!(payload.validate_xml().is_ok());
    }

    #[test]
    fn change_devel_command_is_complete_and_shell_safe() {
        let data = NoRecordedDevel::new("devel:tools", "foo", "openSUSE:Factory", "foo")
            .with_source_git_backed(Some(false));
        assert_eq!(
            change_devel_command(&data),
            "geectl request file-change-devel --source-project 'devel:tools' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:tools as the devel project of openSUSE:Factory/foo' --live"
        );
        // A home/branch source proposes no devel: the placeholder
        // is quoted, so it cannot parse as a redirection.
        let home = NoRecordedDevel::new(
            "home:alice:branches:openSUSE:Factory",
            "foo",
            "openSUSE:Factory",
            "foo",
        )
        .with_source_git_backed(Some(false));
        assert_eq!(
            change_devel_command(&home),
            "geectl request file-change-devel --source-project '<devel-project>' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record the devel project of openSUSE:Factory/foo' --live"
        );
        // Each refusal state names its own lead-in: recording a
        // missing devel happens first, changing a recorded one
        // replaces it.
        assert_eq!(
            change_devel_remediation(&data, "record the devel project first:"),
            "record the devel project first: geectl request file-change-devel --source-project 'devel:tools' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:tools as the devel project of openSUSE:Factory/foo' --live"
        );
        assert_eq!(
            change_devel_remediation(&data, "change the devel project:"),
            "change the devel project: geectl request file-change-devel --source-project 'devel:tools' --source-package 'foo' --target-project 'openSUSE:Factory' --target-package 'foo' --description 'Record devel:tools as the devel project of openSUSE:Factory/foo' --live"
        );
    }

    #[test]
    fn change_devel_remediation_names_the_git_file_for_a_git_backed_source() {
        // A git-backed source cannot be recorded by a change_devel
        // request: the remediation names the Factory git file
        // instead, and never renders the command.
        let data = NoRecordedDevel::new(
            "devel:openSUSE:Factory",
            "hwdata",
            "openSUSE:Factory",
            "hwdata",
        )
        .with_source_git_backed(Some(true));
        assert_eq!(
            change_devel_remediation(&data, "record the devel project first:"),
            "the devel project of openSUSE:Factory/hwdata is maintained in openSUSE:Factory pkgs/_meta/devel_packages, not by a change_devel request"
        );
        assert_eq!(
            git_devel_remediation(&data),
            "the devel project of openSUSE:Factory/hwdata is maintained in openSUSE:Factory pkgs/_meta/devel_packages, not by a change_devel request"
        );
        // The flag is off: the command is the remediation.
        let plain = NoRecordedDevel::new("devel:tools", "foo", "openSUSE:Factory", "foo")
            .with_source_git_backed(Some(false));
        assert!(
            change_devel_remediation(&plain, "record the devel project first:")
                .starts_with("record the devel project first: geectl request file-change-devel")
        );
    }

    #[test]
    fn change_devel_remediation_names_neither_command_nor_file_for_an_unknown_git_backed_source() {
        // A status that could not be determined names neither the
        // change-devel command — declined for a git-backed source —
        // nor the git file — wrong for one that is not. Source and
        // target differ, so the test pins which coordinates the
        // message names: the source, whose git-backed status was
        // checked, not the target.
        let data = NoRecordedDevel::new("devel:tools", "bar", "openSUSE:Factory", "foo")
            .with_source_git_backed(None);
        let remediation = change_devel_remediation(&data, "record the devel project first:");
        assert!(!remediation.contains("file-change-devel"), "{remediation}");
        assert!(!remediation.contains("devel_packages"), "{remediation}");
        assert!(
            remediation.contains("could not be determined"),
            "{remediation}"
        );
        assert!(remediation.contains("devel:tools/bar"), "{remediation}");
        assert!(
            !remediation.contains("openSUSE:Factory/foo"),
            "{remediation}"
        );
    }

    #[test]
    fn shell_quote_escapes_a_single_quote() {
        assert_eq!(shell_quote("plain"), "'plain'");
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn change_devel_to_xml_and_validation() {
        let payload = ChangeDevelPayload::new(
            "devel:languages:python",
            "python-foo",
            "openSUSE:Factory",
            "python-foo",
            "Change the devel project for python-foo",
        )
        .expect("test change-devel payload");
        assert_eq!(
            payload.to_xml(),
            "<request>\n  <action type=\"change_devel\">\n    <source project=\"devel:languages:python\" package=\"python-foo\" />\n    <target project=\"openSUSE:Factory\" package=\"python-foo\" />\n  </action>\n  <description>Change the devel project for python-foo</description>\n</request>",
        );
        assert!(payload.validate_xml().is_ok());
        assert!(ChangeDevelPayload::new(
            "devel:languages:python",
            "python-foo",
            "openSUSE:Factory",
            "python-foo?",
            "Change the devel project",
        )
        .is_err());
        assert!(ChangeDevelPayload::new(
            "devel:languages:python",
            "python-foo",
            "openSUSE:Factory",
            "python-foo",
            "",
        )
        .is_err());
    }

    #[test]
    fn delete_to_xml_and_validation() {
        let package = DeletePayload::new(
            "openSUSE:Factory",
            DeleteTarget::Package("foo".to_string()),
            "Drop foo",
        )
        .expect("test delete payload");
        assert_eq!(
            package.to_xml(),
            "<request>\n  <action type=\"delete\">\n    <target project=\"openSUSE:Factory\" package=\"foo\" />\n  </action>\n  <description>Drop foo</description>\n</request>",
        );
        assert!(package.validate_xml().is_ok());
        let repository = DeletePayload::new(
            "openSUSE:Factory",
            DeleteTarget::Repository("standard".to_string()),
            "Drop the standard repository",
        )
        .expect("test delete payload");
        assert!(repository
            .to_xml()
            .contains("<target project=\"openSUSE:Factory\" repository=\"standard\" />"));
        assert!(repository.validate_xml().is_ok());
        let project = DeletePayload::new(
            "home:alice:branches:foo",
            DeleteTarget::WholeProject,
            "Drop the branch project",
        )
        .expect("test delete payload");
        assert!(project
            .to_xml()
            .contains("<target project=\"home:alice:branches:foo\" />"));
        assert!(project.validate_xml().is_ok());
        assert!(DeletePayload::new(
            "openSUSE:Factory",
            DeleteTarget::Package("foo/bar".to_string()),
            "Drop foo",
        )
        .is_err());
        assert!(DeletePayload::new(
            "openSUSE:Factory",
            DeleteTarget::Package("foo".to_string()),
            "   ",
        )
        .is_err());
    }

    #[test]
    fn delete_accept_at_renders_after_description() {
        let payload = DeletePayload::new(
            "openSUSE:Factory",
            DeleteTarget::Package("foo".to_string()),
            "Drop foo",
        )
        .expect("test delete payload")
        .with_accept_at_in_hours(48)
        .expect("48 hours from now is representable");
        let xml = payload.to_xml();
        assert!(
            xml.contains("</description>\n  <accept_at>"),
            "accept_at must follow the description, osc order: {xml}"
        );
        assert!(
            xml.ends_with("</accept_at>\n</request>"),
            "accept_at must close the document: {xml}"
        );
        assert!(
            xml.ends_with("+00:00</accept_at>\n</request>"),
            "accept_at must carry a UTC offset: {xml}"
        );
        assert!(payload.validate_xml().is_ok());
        assert!(payload.accept_at().is_some());
        // Without the timer the rendering is unchanged.
        let plain = DeletePayload::new(
            "openSUSE:Factory",
            DeleteTarget::Package("foo".to_string()),
            "Drop foo",
        )
        .expect("test delete payload");
        assert!(!plain.to_xml().contains("accept_at"));
        assert!(plain.accept_at().is_none());
        assert!(plain.validate_xml().is_ok());
    }

    #[test]
    fn iso8601_utc_conversion_matches_known_instants() {
        // Epoch, a second before Y2K, the 400-year leap day, a
        // 4-year leap day, a plain instant, the century non-leap
        // year (2100 has no Feb 29, so Mar 1 follows Feb 28), and
        // the 32-bit rollover.
        assert_eq!(
            iso8601_utc_from_unix(0).unwrap(),
            "1970-01-01T00:00:00+00:00"
        );
        assert_eq!(
            iso8601_utc_from_unix(946_684_799).unwrap(),
            "1999-12-31T23:59:59+00:00"
        );
        assert_eq!(
            iso8601_utc_from_unix(951_782_400).unwrap(),
            "2000-02-29T00:00:00+00:00"
        );
        assert_eq!(
            iso8601_utc_from_unix(1_709_164_800).unwrap(),
            "2024-02-29T00:00:00+00:00"
        );
        assert_eq!(
            iso8601_utc_from_unix(1_795_350_896).unwrap(),
            "2026-11-22T12:34:56+00:00"
        );
        assert_eq!(
            iso8601_utc_from_unix(4_107_542_400).unwrap(),
            "2100-03-01T00:00:00+00:00"
        );
        assert_eq!(
            iso8601_utc_from_unix(2_147_483_647).unwrap(),
            "2038-01-19T03:14:07+00:00"
        );
        // An instant past year 9999 is out of range, not the epoch.
        assert_eq!(iso8601_utc_from_unix(253402300800), None);
    }

    #[test]
    fn accept_at_in_hours_rejects_overflow() {
        let err = DeletePayload::new(
            "openSUSE:Factory",
            DeleteTarget::Package("foo".to_string()),
            "Drop foo",
        )
        .expect("test delete payload")
        .with_accept_at_in_hours(u64::MAX)
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("too many"), "{}", err.context);
    }

    #[test]
    fn accept_at_in_hours_year_bound() {
        // ~6,900 years out is still representable (year ~8870);
        // ~11,400 years out lands past year 9999, the most the
        // four-digit format carries.
        let payload = DeletePayload::new(
            "openSUSE:Factory",
            DeleteTarget::Package("foo".to_string()),
            "Drop foo",
        )
        .expect("test delete payload");
        assert!(payload.clone().with_accept_at_in_hours(60_000_000).is_ok());
        let err = payload.with_accept_at_in_hours(100_000_000).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("too many"), "{}", err.context);
    }

    #[test]
    fn payload_cve_rule_requires_the_entry_to_name_each_cve() {
        // The entry names the CVE: accepted.
        assert!(payload_with_cve().to_xml().contains("CVE-2026-12345"));
        // The entry does not name the CVE: refused.
        let cve = CveId::parse("CVE-2026-12345").unwrap();
        assert!(SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            "Update foo to 2.0: fix CVE-2026-12345",
            "- Update to version 2.0.\n",
            &[cve],
        )
        .is_err());
    }

    #[test]
    fn file_dry_run_returns_none_and_reads_only_the_factory_record() {
        let http =
            with_factory_meta_recording_target(FakeHttp::new(), "devel:languages:python", "foo");
        let http = http.with_get_error(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo",
            ErrorKind::NotFound,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        // The Factory record read ran, then the validator check
        // read the source listing (no package, so the check records
        // the skip): no other meta read, no POST.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/home:scarabeus_iv/foo".to_string(),
                    true
                ),
                (warnings_search_url("devel:languages:python", "foo"), true)
            ]
        );
        assert!(http.post_calls().is_empty());
        // The would-do line plus the full would-be request, recorded
        // in the plan (not just printed).
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] open-pull-request warnings unavailable: no Gitea client wired in".to_string(),
                "[dry-run] would: file submit request for foo to devel:languages:python (unverified: dry-run does not check the scmsync target, source freshness, or open requests)"
                    .to_string(),
                "[dry-run] --- would-be submit request (dry-run) ---".to_string(),
                "[dry-run] source: home:scarabeus_iv/foo".to_string(),
                "[dry-run] target: devel:languages:python/foo".to_string(),
                "[dry-run] description: Update foo to 2.0".to_string(),
                format!("[dry-run] changes entry: {}", payload.changes_entry()),
                format!("[dry-run] {}", payload.to_xml()),
                "[dry-run] --- end of would-be submit request ---".to_string(),
                "[dry-run] target devel verification skipped: home:scarabeus_iv/foo is a home/branch project, not a devel project".to_string(),
                "[dry-run] verified devel:languages:python/foo is the recorded devel project and package of openSUSE:Factory/foo".to_string(),
                "[dry-run] would: supersede the open submit request from home:scarabeus_iv/foo to devel:languages:python/foo with the new request"
                    .to_string(),
                    "[dry-run] skipped: source-vs-base validators: no package home:scarabeus_iv/foo".to_string(),
            ]
        );
    }

    #[test]
    fn file_dry_run_with_failing_warnings_search_plans_the_unavailability() {
        // The warnings search is advisory: a search the filing
        // cannot read leaves the warnings empty and the filing
        // proceeds — the plan names the gap.
        let http =
            with_factory_meta_recording_target(FakeHttp::new(), "devel:languages:python", "foo")
                .with_get_error(
                    &warnings_search_url("devel:languages:python", "foo"),
                    ErrorKind::ServerError,
                );
        let http = http.with_get_error(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo",
            ErrorKind::NotFound,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        assert_eq!(filing.file(&payload()).unwrap(), None);
        assert!(filing.open_submission_warnings().is_empty());
        assert!(
            dry.plan()
                .iter()
                .any(|line| line.contains("open-submission warnings unavailable")),
            "{:?}",
            dry.plan()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_and_refile_dry_run_accept_a_home_cleanup_payload() {
        // Both filing methods carry the home case end to end: the
        // guard refuses a non-home cleanup at filing, so a home
        // cleanup payload is what reaches filing here.
        let http =
            with_factory_meta_recording_target(FakeHttp::new(), "devel:languages:python", "foo");
        let http = http.with_get_error(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo",
            ErrorKind::NotFound,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        assert_eq!(filing.file(&payload()).unwrap(), None);
        assert_eq!(filing.refile(&payload(), "42").unwrap(), None);
        // One Factory record read per filing: file and refile
        // each verify the target against the Factory record - and
        // each validator check reads the source listing once.
        assert_eq!(http.get_calls().len(), 6);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_returns_id_when_no_open_sr() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // The guard read the target project meta first, then the
        // version guard read both specs, then the open-request
        // search ran, then the filing POST.
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 7);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_with_failing_warnings_search_files() {
        // The warnings search is advisory in live mode too: a
        // search the filing cannot read files the request with no
        // warnings, instead of refusing a legitimate filing.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        )
        .with_get_error(
            &warnings_search_url("devel:languages:python", "foo"),
            ErrorKind::ServerError,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert!(filing.open_submission_warnings().is_empty());
        assert_eq!(http.post_calls().len(), 1);
    }

    /// A live filing's canned responses for `payload()`, with the
    /// guard's target-meta read and the version guard's spec reads
    /// for the given versions: the hop-scoped search is empty and
    /// filing creates 1400001.
    fn file_http_with_versions(source_version: &str, target_version: &str) -> FakeHttp {
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        // The post-create sweep re-reads the hop after the create:
        // the canned filing answers it with an empty collection.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='home:scarabeus_iv'",
                "source/@package='foo'",
                "target/@project='devel:languages:python'",
                "target/@package='foo'",
            ],
        );
        with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            source_version,
            "devel:languages:python",
            "foo",
            target_version,
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        )
    }

    #[test]
    fn file_live_refuses_a_version_downgrade() {
        // The filed version is older than the target's: the filing
        // is refused before any search or filing POST, naming both
        // versions.
        let http = file_http_with_versions("1.0", "2.0");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "error: version-downgrade: foo.spec: filed version 1.0 is older than 2.0 in the target — a downgrade"
            ),
            "{}",
            err.context
        );
        // Only the target-meta read and the registry reads ran:
        // no search, no filing POST.
        assert_eq!(http.get_calls().len(), 6);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_files_an_equal_version() {
        // The filed version equals the target's: not a downgrade,
        // so the filing proceeds.
        let http = file_http_with_versions("2.0", "2.0")
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<directory name=\"home:scarabeus_iv/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.changes",
                CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                CHANGES_BASE,
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRelease: 1\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRelease: 1\n%changelog\n",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_files_a_higher_version() {
        // The filed version is newer than the target's: the filing
        // proceeds.
        let http = file_http_with_versions("2.0", "1.0")
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<directory name=\"home:scarabeus_iv/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.changes",
                CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                CHANGES_BASE,
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRelease: 1\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 1.0\nRelease: 1\n%changelog\n",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_files_when_the_target_package_does_not_exist_yet() {
        // No target package yet: the target spec read 404s and the
        // expanded listing 404s too, so there is no version to
        // compare against and the first submission proceeds.
        let probe = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='home:scarabeus_iv'",
                "source/@package='foo'",
                "target/@project='devel:languages:python'",
                "target/@package='foo'",
            ],
        );
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
                "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRelease: 1\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<directory name=\"home:scarabeus_iv/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.changes",
                CHANGES_NEW,
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo?expand=1",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                ErrorKind::NotFound,
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // The guard read the target project meta first, then the
        // version-guard spec reads ran, then the open-request
        // search ran, then the filing POST.
        // The validator check reads the source and target
        // listings (the target one 404s) on top of the
        // filing's own reads.
        assert_eq!(http.get_calls().len(), 7);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_refuses_when_the_source_version_is_missing() {
        // The source spec carries no Version: the filing refuses
        // fail-closed instead of filing blind.
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
                "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                "Name: foo\nRelease: 1\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRelease: 1\n",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<directory name=\"home:scarabeus_iv/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload()).unwrap_err();

        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "error: version-downgrade: foo.spec: cannot read the Version of the new spec (it carries no Version:)"
            ),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 6);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_refuses_when_the_source_version_is_empty() {
        // The source spec carries an empty `Version:`: nothing
        // parses out of it, so the filing refuses fail-closed
        // instead of filing blind.
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
                "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                "Name: foo\nVersion: \nRelease: 1\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRelease: 1\n",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<directory name=\"home:scarabeus_iv/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "error: version-downgrade: foo.spec: cannot read the Version of the new spec (it carries no Version:)"
            ),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 6);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_refuses_when_the_target_version_is_missing() {
        // The target spec carries no Version: the filing refuses
        // fail-closed instead of filing blind.
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
                "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRelease: 1\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nRelease: 1\n",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<directory name=\"home:scarabeus_iv/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "error: version-downgrade: foo.spec: cannot read the Version of the base spec (it carries no Version:)"
            ),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 6);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_refuses_when_a_version_carries_a_macro() {
        // A macro in the filed Version cannot be ordered: the
        // filing refuses fail-closed instead of comparing the
        // literal text.
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
                "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                "Name: foo\nVersion: %{version}\nRelease: 1\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRelease: 1\n",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<directory name=\"home:scarabeus_iv/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "error: version-downgrade: foo.spec: cannot compare versions: the filed Version \"%{version}\" contains a macro, so no ordering exists"
            ),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 6);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_refuses_a_tilde_pre_release_downgrade() {
        // A tilde sorts before the release: filing `1.0~rc1` over
        // `1.0` is a downgrade by RPM comparison, where a plain
        // string comparison would have filed it.
        let http = file_http_with_versions("1.0~rc1", "1.0");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context
                .contains("filed version 1.0~rc1 is older than 1.0 in the target — a downgrade"),
            "{}",
            err.context
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_files_a_dash_rc_version_over_the_release() {
        // A `-rc.1` without a tilde is a further segment to rpm,
        // so `1.0.1-rc.1` files over `1.0.1` — the opposite of the
        // changelog validator's ordering.
        let http = file_http_with_versions("1.0.1-rc.1", "1.0.1")
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<directory name=\"home:scarabeus_iv/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.changes",
                CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                CHANGES_BASE,
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                "Name: foo\nVersion: 1.0.1-rc.1\nRelease: 1\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 1.0.1\nRelease: 1\n%changelog\n",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_refuses_a_caret_snapshot_downgrade() {
        // A caret sorts before any real segment: filing
        // `2.0^git1` over `2.0.1` is a downgrade by RPM
        // comparison, where the old caret rule would have filed
        // it as newer.
        let http = file_http_with_versions("2.0^git1", "2.0.1");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context
                .contains("filed version 2.0^git1 is older than 2.0.1 in the target — a downgrade"),
            "{}",
            err.context
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_files_a_release_over_a_caret_snapshot() {
        // The other direction: `2.0.1` over `2.0^git1` is a
        // legitimate upgrade, not a downgrade.
        let http = file_http_with_versions("2.0.1", "2.0^git1");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_files_when_the_source_package_is_absent() {
        // The source package does not exist for this caller: the
        // spec read 404s and the expanded listing 404s too, so
        // there is no filed Version to compare and the guard is
        // skipped — the filing proceeds, the same "no version yet"
        // the target side already treats as proceeding.
        let probe = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='home:scarabeus_iv'",
                "source/@package='foo'",
                "target/@project='devel:languages:python'",
                "target/@package='foo'",
            ],
        );
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
                "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo?expand=1",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                ErrorKind::NotFound,
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // The validator check reads the source listing (404,
        // so it stops there) on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 6);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_refuses_when_the_target_version_carries_a_macro() {
        // A macro in the target Version cannot be ordered either:
        // the filing refuses fail-closed instead of comparing the
        // literal text.
        let http = file_http_with_versions("2.0", "%{version}");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "error: version-downgrade: foo.spec: cannot compare versions: the target Version \"%{version}\" contains a macro, so no ordering exists"
            ),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 6);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_files_when_the_source_package_carries_no_spec() {
        // The source package exists but carries no spec file at
        // all: there is no filed Version to compare, so the guard
        // is skipped and the filing proceeds.
        let probe = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='home:scarabeus_iv'",
                "source/@package='foo'",
                "target/@project='devel:languages:python'",
                "target/@package='foo'",
            ],
        );
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
                "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo?expand=1",
                "<directory name=\"home:scarabeus_iv/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.tar.gz\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<directory name=\"home:scarabeus_iv/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.tar.gz\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // The validator check reads the source listing (no
        // `.spec` in it, so it stops there) on top of the
        // filing's own reads.
        assert_eq!(http.get_calls().len(), 6);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_files_when_the_target_package_carries_no_spec() {
        // The target package exists but carries no spec file at
        // all: there is no current Version to compare against, so
        // the guard is skipped and the filing proceeds, the same
        // as a spec-less source.
        let probe = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='home:scarabeus_iv'",
                "source/@package='foo'",
                "target/@project='devel:languages:python'",
                "target/@package='foo'",
            ],
        );
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
                "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRelease: 1\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<directory name=\"home:scarabeus_iv/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.changes",
                CHANGES_NEW,
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo?expand=1",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.tar.gz\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.tar.gz\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // The validator check reads the source and target
        // listings on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 7);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_files_when_the_source_carries_several_specs() {
        // Several spec files, none named after the package and none
        // shared with the target: the version validator compares
        // each shared spec by name, so with nothing shared there is
        // nothing to compare — the old ambiguity refusal is gone
        // and the filing proceeds. Each spec carries its own
        // `.changes` file, so the changelog validator is quiet too.
        let probe = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='home:scarabeus_iv'",
                "source/@package='foo'",
                "target/@project='devel:languages:python'",
                "target/@package='foo'",
            ],
        );
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo",
            "<directory name=\"home:scarabeus_iv/foo\"><entry name=\"bar.spec\"/><entry name=\"baz.spec\"/><entry name=\"bar.changes\"/><entry name=\"baz.changes\"/></directory>",
        )
        .with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/bar.spec",
            "Name: bar\nVersion: 1.0\nRelease: 1\n%changelog\n",
        )
        .with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/baz.spec",
            "Name: baz\nVersion: 1.0\nRelease: 1\n%changelog\n",
        )
        .with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/bar.changes",
            "-------------------------------------------------------------------\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a crash (boo#123456)\n",
        )
        .with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/baz.changes",
            "-------------------------------------------------------------------\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a crash (boo#123456)\n",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/foo",
            "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
            "Name: foo\nVersion: 2.0\nRelease: 1\n%changelog\n",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
            CHANGES_BASE,
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
        .with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        )
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn refile_live_refuses_a_version_downgrade() {
        // The downgrade validator runs on the refile path too:
        // the target-meta read runs first, then the old request
        // reads, then the validator refuses before any filing POST.
        let http = refile_http_with_versions("1.0", "2.0");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.refile(&payload(), "1397357").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context
                .contains("filed version 1.0 is older than 2.0 in the target — a downgrade"),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 7);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_forward_live_refuses_a_version_downgrade() {
        // The downgrade validator runs on the forward path too:
        // the foreign-forward guard search runs first, then the
        // target-meta read, then the registry reads, then the
        // validator refuses before any filing POST.
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "1.0",
            "devel:languages:python",
            "foo",
            "2.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
            &forward_guard_search_url(),
            "<collection matches=\"0\"></collection>",
        )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file_forward(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context
                .contains("filed version 1.0 is older than 2.0 in the target — a downgrade"),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 6);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_reads_the_source_version_from_the_renamed_spec() {
        // The source spec kept another name after a rename: the
        // direct read 404s, and the expanded listing names the one
        // spec the package carries.
        let probe = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='home:scarabeus_iv'",
                "source/@package='foo'",
                "target/@project='devel:languages:python'",
                "target/@package='foo'",
            ],
        );
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
        )
            .with_get_error(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo?expand=1",
                "<directory name=\"home:scarabeus_iv/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"bar.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/bar.spec",
                "Name: bar\nVersion: 2.0\nRelease: 1\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<directory name=\"home:scarabeus_iv/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"bar.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"bar.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/bar.changes",
                CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 1.0\nRelease: 1\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                CHANGES_BASE,
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_dry_run_refuses_a_downgrade() {
        // The version-downgrade validator runs identically in
        // dry-run and live: a dry-run filing of a downgrade to a
        // release target refuses, instead of printing "would file"
        // for a filing the live path would refuse.
        let http = file_http_with_versions("1.0", "2.0");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "error: version-downgrade: foo.spec: filed version 1.0 is older than 2.0 in the target — a downgrade"
            ),
            "{}",
            err.context
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_dry_run_plan_carries_a_non_http_url_source_skip_line() {
        // An ftp-only Source: is not downloadable, so no vertical
        // is constructed and no podman probe runs — the URL
        // validator reports the skip, and the dry-run plan renders
        // it from the one report like any other skipped line.
        let http = file_http_with_versions("2.0", "2.0")
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRelease: 1\nSource0: ftp://example.com/foo-1.0.tar.gz\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<directory name=\"home:scarabeus_iv/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/><entry name=\"foo-1.0.tar.gz\"/></directory>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(filing.file(&payload()).unwrap(), None);
        assert!(
            dry.plan()
                .iter()
                .any(|line| line
                    == "[dry-run] skipped: source-urls: non-http(s) URL: foo-1.0.tar.gz"),
            "plan carries the URL skip line: {:?}",
            dry.plan()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn refile_dry_run_refuses_a_downgrade() {
        // The version-downgrade validator runs identically in
        // dry-run and live, on the refile path too.
        let http = refile_http_with_versions("1.0", "2.0");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.refile(&payload(), "1397357").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "error: version-downgrade: foo.spec: filed version 1.0 is older than 2.0 in the target — a downgrade"
            ),
            "{}",
            err.context
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_forward_dry_run_refuses_a_downgrade() {
        // The version-downgrade validator runs identically in
        // dry-run and live, on the forward path too.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "1.0",
            "devel:languages:python",
            "foo",
            "2.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
            &forward_guard_search_url(),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file_forward(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "error: version-downgrade: foo.spec: filed version 1.0 is older than 2.0 in the target — a downgrade"
            ),
            "{}",
            err.context
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_forward_dry_run_refusal_flattens_a_finding_to_one_line() {
        // A tab inside an unreferenced file name reaches the
        // refusal error flattened to one terminal-safe line: the
        // error context is printed verbatim and into error JSON,
        // so a raw tab must never survive in it.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
            &forward_guard_search_url(),
            "<collection matches=\"0\"></collection>",
        )
        .with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo",
            "<directory name=\"home:scarabeus_iv/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/><entry name=\"evil\tfile.tar.gz\"/></directory>",
        )
        .with_get(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo?expand=1",
            "<directory name=\"home:scarabeus_iv/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/><entry name=\"evil\tfile.tar.gz\"/></directory>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file_forward(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context
                .contains("evil file.tar.gz is not referenced by any Source: or Patch: entry"),
            "{}",
            err.context
        );
        assert!(
            !err.context.contains("evil\tfile.tar.gz"),
            "refusal flattens the finding: {}",
            err.context
        );
        assert!(http.post_calls().is_empty());
    }

    fn factory_payload() -> SrPayload {
        // A devel -> Factory filing keeps the devel package: cleanup
        // from a non-home source is refused, so the helper opts out.
        SrPayload::new(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap()
        .without_cleanup()
    }

    fn factory_search_url() -> String {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        obs.search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap()
    }

    #[test]
    fn file_live_factory_target_from_recorded_devel_files() {
        // The source is the recorded devel project and package of
        // the target: the Factory submission files.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
        .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(&factory_search_url(), "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // The devel check read the target meta first, then the
        // guard read the target project meta, then the open-request
        // search ran, then the new-dependency check read both specs
        // and listed both packages again, then the filing POST.
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 9);
        assert_eq!(
            http.get_calls()[0],
            (
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                true
            )
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_files_a_downgrade_to_factory() {
        // A downgrade is fine on Tumbleweed: the filed version is
        // older than the target's, but the target is Factory, so
        // the version validator stays quiet and the filing proceeds.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "1.0",
            "openSUSE:Factory",
            "foo",
            "2.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/foo",
            "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
            CHANGES_NEW,
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo",
            "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
            CHANGES_BASE,
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/_meta",
            "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
        )
        .with_get(&factory_search_url(), "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 1.0\nRelease: 1\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRelease: 1\n%changelog\n",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_dry_run_files_a_downgrade_to_factory() {
        // The same downgrade in dry-run prints "would file": the
        // validator allows it on Tumbleweed, live and dry-run alike.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "1.0",
            "openSUSE:Factory",
            "foo",
            "2.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/foo",
            "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
            CHANGES_NEW,
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo",
            "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
            CHANGES_BASE,
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/_meta",
            "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
        )
        .with_get(&factory_search_url(), "<collection matches=\"0\"></collection>")
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 1.0\nRelease: 1\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRelease: 1\n%changelog\n",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(filing.file(&factory_payload()).unwrap(), None);
        assert!(http.post_calls().is_empty());
        assert!(
            dry.plan().iter().any(|line| line.contains(
                "would: file submit request for foo to openSUSE:Factory"
            )),
            "plan: {:?}",
            dry.plan()
        );
    }

    #[test]
    fn file_live_factory_target_new_package_files() {
        // No Factory record yet: the first submission from devel
        // proceeds — the 404 probes the Factory project first, and
        // the version guard finds no target package either, so there
        // is no version to compare against.
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='devel:languages:python'",
                "source/@package='foo'",
                "target/@project='openSUSE:Factory'",
                "target/@package='foo'",
            ],
        );
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRelease: 1\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?expand=1",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                ErrorKind::NotFound,
            )
            .with_get(
                &factory_search_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let http = http.with_get(
            &warnings_search_url("openSUSE:Factory", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn new_dep_present_in_factory_files() {
        // The source adds `Requires: baz` over the target: baz
        // exists in Factory, so the filing proceeds.
        let http = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='devel:languages:python'",
                "source/@package='foo'",
                "target/@project='openSUSE:Factory'",
                "target/@package='foo'",
            ],
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: baz >= 1.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW_DEP,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                "<package name=\"baz\" project=\"openSUSE:Factory\"/>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
        // The devel check read the target meta, the scmsync check
        // read the target project meta, the version guard read both
        // specs, the open-request search ran, the new-dependency
        // check read both specs and listed both packages, then
        // the Factory meta read for the new dep ran.
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 10);
    }

    #[test]
    fn new_dep_in_uppercase_spec_refuses() {
        // The source carries only `FOO.SPEC`, adding `Requires:
        // baz` over the target: the gate reads the uppercase
        // spec, so the filing is refused for the missing dep —
        // a case-sensitive filter would skip the check and file.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"FOO.SPEC\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/FOO.SPEC",
                "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: baz\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("`baz`"), "{}", err.context);
        assert!(
            err.context.contains("--allow-missing-factory-dep baz"),
            "refusal names the opt-out: {}",
            err.context
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn new_deps_missing_from_factory_refuse() {
        // The source adds `Requires: baz` and `Requires: qux`:
        // neither is in Factory, so the filing is refused before
        // anything is filed, naming both deps and the flag that
        // allows each one.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: baz\nRequires: qux\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/qux/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("new hard dependencies"),
            "refusal names the plural: {}",
            err.context
        );
        assert!(err.context.contains("`baz`"), "{}", err.context);
        assert!(err.context.contains("`qux`"), "{}", err.context);
        assert!(
            err.context.contains("not in openSUSE:Factory"),
            "{}",
            err.context
        );
        assert!(
            err.context.contains("--allow-missing-factory-dep baz"),
            "refusal names the opt-out: {}",
            err.context
        );
        assert!(
            err.context.contains("--allow-missing-factory-dep qux"),
            "refusal names the opt-out: {}",
            err.context
        );
        assert!(http.post_calls().is_empty());
        // The devel check read the target meta, the scmsync check
        // read the target project meta, the version guard read both
        // specs, the open-request search ran, the new-dependency
        // check read both specs and listed both packages, then
        // the two Factory meta reads ran.
        assert_eq!(http.get_calls().len(), 8);
    }

    #[test]
    fn new_dep_with_invalid_name_is_skipped_not_refused() {
        // The source adds `Requires: foo*`: `*` can never be part
        // of a package name, so no Factory package could carry it —
        // the check skips it instead of refusing, and the filing
        // proceeds. No Factory meta read for it is ever attempted:
        // the URL has no stub, and a probe would fail the filing.
        let http = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='devel:languages:python'",
                "source/@package='foo'",
                "target/@project='openSUSE:Factory'",
                "target/@package='foo'",
            ],
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: foo*\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW_DEP,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
        // The devel check read the target meta, the scmsync check
        // read the target project meta, the version guard read both
        // specs, the open-request search ran, and the
        // new-dependency check read both specs and listed both
        // packages — and no Factory meta read for `foo*` ran.
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 9);
    }

    #[test]
    fn new_dep_in_second_spec_refuses() {
        // The source ships two specs: foo.spec carries only the
        // old dep, bar.spec adds `Requires: baz` — the union
        // reads the second spec, so the filing is refused for
        // the dep the first spec never names.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"bar.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/bar.spec",
                "Name: bar\nVersion: 2.0\nRequires: baz\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("`baz`"), "{}", err.context);
        assert!(
            err.context.contains("--allow-missing-factory-dep baz"),
            "refusal names the opt-out: {}",
            err.context
        );
        assert!(http.post_calls().is_empty());
        assert_eq!(http.get_calls().len(), 7);
    }

    #[test]
    fn new_dep_in_uppercase_second_spec_refuses() {
        // The source ships two specs: foo.spec carries only the
        // old dep, BAR.SPEC adds `Requires: baz` — the union
        // reads the uppercase second spec, so the filing is
        // refused for the dep the first spec never names.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"BAR.SPEC\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/BAR.SPEC",
                "Name: bar\nVersion: 2.0\nRequires: baz\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("`baz`"), "{}", err.context);
        assert!(
            err.context.contains("--allow-missing-factory-dep baz"),
            "refusal names the opt-out: {}",
            err.context
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn doc_subpackage_in_second_spec_is_self_provided() {
        // The doc subpackage lives in its own spec file
        // (foo-doc.spec, Name: foo-doc) outside the main spec's
        // `%package` lines: the union still counts it as a
        // package this submission provides, so a `Requires:`
        // on it is not refused.
        let http = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='devel:languages:python'",
                "source/@package='foo'",
                "target/@project='openSUSE:Factory'",
                "target/@package='foo'",
            ],
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: foo-doc\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW_DEP,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo-doc.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\"/><entry name=\"foo-doc.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo-doc.spec",
                "Name: foo-doc\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo-doc.changes",
                "-------------------------------------------------------------------\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a crash (boo#123456)\n  * Add a dependency.\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 9);
        // The doc dep costs no Factory read: it is provided by
        // the submission itself, so no meta read for it runs.
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.ends_with("openSUSE:Factory/foo-doc/_meta")),
            "{:?}",
            http.get_calls()
        );
    }

    #[test]
    fn spec_requires_unions_listed_specs_when_the_package_spec_is_absent() {
        // No foo.spec: the listing names bar.spec and baz.spec;
        // both are read and unioned, not just the first.
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"bar.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"baz.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/bar.spec",
                "Name: bar\nVersion: 2.0\nRequires: one\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/baz.spec",
                "Name: baz\nVersion: 2.0\nRequires: two\n",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let info = filing
            .spec_requires("devel:languages:python", "foo")
            .unwrap()
            .unwrap();
        assert_eq!(info.name.as_deref(), Some("bar"));
        assert_eq!(info.requires, ["one", "two"]);
        assert_eq!(info.other_names, ["baz"]);
        // The listed-spec reads ride `get_bytes`, like the
        // package-named one: they are canned with `with_get`,
        // which answers either route, so only the call log pins
        // it.
        for url in [
            "https://api.opensuse.org/source/devel:languages:python/foo/bar.spec",
            "https://api.opensuse.org/source/devel:languages:python/foo/baz.spec",
        ] {
            assert!(
                http.get_bytes_calls()
                    .iter()
                    .any(|(called, _)| called == url),
                "the listed-spec read of {url} rides get_bytes: {:?}",
                http.get_bytes_calls()
            );
            assert!(
                !http.get_calls().iter().any(|(called, _)| called == url),
                "the listed-spec read of {url} must not ride get: {:?}",
                http.get_calls()
            );
        }
    }

    /// A `.changes` file carrying one new entry over the base, for
    /// the filing validator fixtures: the newest entry is a plain
    /// fix, the older entries are the ones the target carries.
    const CHANGES_NEW: &str = "-------------------------------------------------------------------\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";
    /// The target `.changes` file: the two older entries, no new one.
    const CHANGES_BASE: &str = "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";

    /// The source and target specs for the validator tests: the
    /// source drops the holder, the target carries it.
    fn validator_http(source_spec: &str, target_spec: &str) -> FakeHttp {
        FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                source_spec,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                target_spec,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                CHANGES_BASE,
            )
    }

    #[test]
    fn check_source_validators_warns_when_the_source_drops_a_holder() {
        // The target carries the Ioda-Net holder and the source
        // drops it: the filing proceeds — a warning, never a
        // refusal — and the finding is recorded on the filing.
        let http = validator_http(
            "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
            "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann\n# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        filing.check_source_validators(&factory_payload()).unwrap();
        let findings = filing.validator_findings();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity.as_str(), "warning");
        assert_eq!(findings[0].rule, "copyright-holder-removed");
        assert!(
            findings[0].message.contains("Ioda-Net"),
            "finding names the dropped holder: {}",
            findings[0].message
        );
    }

    #[test]
    fn check_source_validators_is_quiet_when_holders_match() {
        let http = validator_http(
            "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann\n# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
            "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann\n# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        filing.check_source_validators(&factory_payload()).unwrap();
        assert!(filing.validator_findings().is_empty());
    }

    #[test]
    fn check_source_validators_passes_without_a_downloader_when_no_url_sources_exist() {
        // No URL Source: anywhere: no vertical is constructed and
        // no podman probe runs, so the check passes on any host —
        // a runner with no podman files the same filing. The
        // local tarball rides the listing so the source-files
        // validator resolves the Source: entry.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo-1.0.tar.gz\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nSource0: foo-1.0.tar.gz\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo-1.0.tar.gz\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nSource0: foo-1.0.tar.gz\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                CHANGES_BASE,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        filing.check_source_validators(&factory_payload()).unwrap();
        assert!(filing.validator_findings().is_empty());
        assert!(
            !filing
                .validator_skipped()
                .iter()
                .any(|line| line.contains("source-urls")),
            "no URL check ran: {:?}",
            filing.validator_skipped()
        );
    }

    #[test]
    fn check_source_validators_passes_the_full_file_set_to_the_registry() {
        // The registry sees the filing's files as they stand: the
        // spec and `.changes` contents, and every other file by
        // name only — a tarball is present as a name with empty
        // content, never read over the API. The fake has no tarball
        // read registered, so a read would fail the check.
        use crate::validators::{SourceValidator, ValidationCtx};
        use std::sync::Mutex;
        struct RecordingValidator;
        static SEEN: Mutex<Vec<(String, String, String)>> = Mutex::new(Vec::new());
        impl SourceValidator for RecordingValidator {
            fn name(&self) -> &'static str {
                "recorder"
            }

            fn validate(
                &self,
                new_files: &EffectivePackage,
                base_files: Option<&EffectivePackage>,
                _ctx: ValidationCtx<'_>,
            ) -> Vec<Finding> {
                let mut seen = SEEN.lock().unwrap();
                seen.extend(
                    new_files
                        .files()
                        .iter()
                        .map(|(name, content)| ("new".to_string(), name.clone(), content.clone())),
                );
                if let Some(base_files) = base_files {
                    seen.extend(base_files.files().iter().map(|(name, content)| {
                        ("base".to_string(), name.clone(), content.clone())
                    }));
                }
                Vec::new()
            }
        }
        static RECORDER: RecordingValidator = RecordingValidator;
        SEEN.lock().unwrap().clear();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo-1.0.tar.gz\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nSource0: foo-1.0.tar.gz\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo-1.0.tar.gz\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nSource0: foo-1.0.tar.gz\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                CHANGES_BASE,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let mut registry = ValidatorRegistry::new();
        registry.register(&RECORDER);
        let filing = SrFiling::new(&obs, &dry, registry);
        filing.check_source_validators(&factory_payload()).unwrap();
        assert!(filing.validator_findings().is_empty());
        let seen = SEEN.lock().unwrap();
        for (side, name, content) in [
            (
                "new",
                "foo.spec",
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nSource0: foo-1.0.tar.gz\n%changelog\n",
            ),
            ("new", "foo-1.0.tar.gz", ""),
            (
                "base",
                "foo.spec",
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nSource0: foo-1.0.tar.gz\n%changelog\n",
            ),
            ("base", "foo-1.0.tar.gz", ""),
        ] {
            assert!(
                seen.iter()
                    .any(|(s, n, c)| s == side && n == name && c == content),
                "registry saw ({side}, {name}): {seen:?}"
            );
        }
        for (side, name) in [("new", "foo.changes"), ("base", "foo.changes")] {
            assert!(
                seen.iter()
                    .any(|(s, n, c)| s == side && n == name && c.contains("- Update to 2.0")),
                "registry saw ({side}, {name}) with the entry: {seen:?}"
            );
        }
        // The `.spec` / `.changes` reads ride `get_bytes`, not
        // `get`: a canned string body is the same response either
        // way, so only the call log pins the routing — a `get`
        // regression would otherwise pass silently.
        for url in [
            "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
            "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
        ] {
            assert!(
                http.get_bytes_calls()
                    .iter()
                    .any(|(called, _)| called == url),
                "the validator read of {url} rides get_bytes: {:?}",
                http.get_bytes_calls()
            );
            assert!(
                !http.get_calls().iter().any(|(called, _)| called == url),
                "the validator read of {url} must not ride get: {:?}",
                http.get_calls()
            );
        }
    }

    #[test]
    fn check_source_validators_skips_a_first_submission() {
        // The target package does not exist yet, so there is no
        // base to compare against.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                ErrorKind::NotFound,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        filing.check_source_validators(&factory_payload()).unwrap();
        assert!(filing.validator_findings().is_empty());
    }

    #[test]
    fn check_source_validators_records_the_skip_on_a_credential_less_dry_run() {
        // A non-Factory dry-run without credentials skips the
        // check — but the skip is recorded on the filing, not just
        // logged: the dry-run branch renders the skipped cell on
        // the plan, so a dry-run plan never would-files with empty
        // findings while the live filing may warn or refuse.
        let http = FakeHttp::new();
        let obs = ObsClient::new(&http);
        let dry = DryRun::default();
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        filing.check_source_validators(&payload()).unwrap();
        assert!(http.get_calls().is_empty());
        assert_eq!(
            filing.validator_skipped(),
            vec!["skipped: source-vs-base validators: no OBS credentials in dry-run".to_string()]
        );
    }

    #[test]
    fn check_source_validators_refuses_on_an_error_finding() {
        // An error finding refuses the filing: a fake validator
        // that always errors, run through the same seam the
        // filing uses.
        use crate::validators::{SourceValidator, ValidationCtx};
        struct ErrorValidator;
        impl SourceValidator for ErrorValidator {
            fn name(&self) -> &'static str {
                "fake-error"
            }

            fn validate(
                &self,
                _new_files: &EffectivePackage,
                _base_files: Option<&EffectivePackage>,
                _ctx: ValidationCtx<'_>,
            ) -> Vec<Finding> {
                vec![Finding::error("fake-rule", "fake problem".to_string())]
            }
        }
        static ERROR_VALIDATOR: ErrorValidator = ErrorValidator;
        let http = validator_http(
            "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
            "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let mut registry = ValidatorRegistry::new();
        registry.register(&ERROR_VALIDATOR);
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .check_source_validators(&factory_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains("fake-rule"),
            "refusal names the error finding: {err}"
        );
        // The refusal carries its findings on the report too: a
        // caller that needs the refusing rule matches on the typed
        // findings, never on the rendered error string.
        let findings = filing.validator_findings();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "fake-rule");
        assert_eq!(findings[0].severity.as_str(), "error");
    }

    #[test]
    fn check_source_validators_refuses_without_podman_when_a_download_is_pending() {
        run_test_in_subprocess(
            "obs::payload::tests::check_source_validators_refuses_without_podman_when_a_download_is_pending_subprocess_helper",
            &[("PATH", "/nonexistent"), ("GEectl_PODMAN_SUBPROCESS", "1")],
        );
    }

    /// Helper run only as a subprocess by
    /// `check_source_validators_refuses_without_podman_when_a_download_is_pending`:
    /// podman availability is read off PATH, which cannot be
    /// scrubbed in-process without changing what other tests in
    /// the shared process resolve. Run directly it does nothing.
    #[test]
    fn check_source_validators_refuses_without_podman_when_a_download_is_pending_subprocess_helper()
    {
        if std::env::var("GEectl_PODMAN_SUBPROCESS").as_deref() != Ok("1") {
            return;
        }
        // A clean run with a pending download refuses for the
        // missing podman — and the refusal carries its findings on
        // the report too, like the error refusal above: a warning
        // from a fake validator rides along, so the report holds
        // the whole run, not only the refusing half.
        use crate::validators::{SourceValidator, ValidationCtx};
        struct WarningValidator;
        impl SourceValidator for WarningValidator {
            fn name(&self) -> &'static str {
                "fake-warning"
            }

            fn validate(
                &self,
                _new_files: &EffectivePackage,
                _base_files: Option<&EffectivePackage>,
                _ctx: ValidationCtx<'_>,
            ) -> Vec<Finding> {
                vec![Finding::warning("fake-warning", "fake warning".to_string())]
            }
        }
        static WARNING_VALIDATOR: WarningValidator = WarningValidator;
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo-2.0.tar.gz\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nSource0: https://example.com/foo-2.0.tar.gz\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                CHANGES_BASE,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let mut registry = ValidatorRegistry::new();
        registry.register(&WARNING_VALIDATOR);
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .check_source_validators(&factory_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string()
                .contains("podman is required to verify URL Source: entries"),
            "refusal names the missing podman: {err}"
        );
        // The refusal carries its findings on the report too: the
        // warning the run produced is recorded, not dropped.
        let findings = filing.validator_findings();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "fake-warning");
        assert_eq!(findings[0].severity.as_str(), "warning");
        assert!(
            filing
                .validator_skipped()
                .iter()
                .any(|line| line == "skipped: source-urls: no downloader"),
            "no-downloader skip is recorded: {:?}",
            filing.validator_skipped()
        );
    }

    #[test]
    fn check_source_validators_reads_the_expanded_file_set_for_a_link_source() {
        // The source is a link package: its plain listing carries
        // only `_link`, so the spec the package builds from lives
        // in the link target. The check reads the expanded file
        // set — the effective package — and warns about the holder
        // the effective spec drops, instead of skipping on the
        // link delta's missing `.spec`.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"_link\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo?expand=1",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec?expand=1",
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes?expand=1",
                CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann\n# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                CHANGES_BASE,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        filing.check_source_validators(&factory_payload()).unwrap();
        let findings = filing.validator_findings();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "copyright-holder-removed");
        // The expanded routes were read, not the plain ones: the
        // listing read is a string GET, the spec read a byte GET.
        assert!(
            http.get_calls().iter().any(|(url, _)| url
                == "https://api.opensuse.org/source/devel:languages:python/foo?expand=1"),
            "expanded listing read: {:?}",
            http.get_calls()
        );
        assert!(
            http.get_bytes_calls().iter().any(|(url, _)| url
                == "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec?expand=1"),
            "expanded spec read: {:?}",
            http.get_bytes_calls()
        );
    }

    #[test]
    fn check_source_validators_reads_an_uppercase_spec() {
        // The source carries only `FOO.SPEC`: the `.spec` filter
        // is case-insensitive, like the reads that decode the
        // spec, so the package is checked, not skipped.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"FOO.SPEC\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"FOO.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/FOO.SPEC",
                "# Copyright (c) 2024 SUSE LLC\nName: FOO\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/FOO.changes",
                CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann\n# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                CHANGES_BASE,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        filing.check_source_validators(&factory_payload()).unwrap();
        let findings = filing.validator_findings();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "copyright-holder-removed");
    }

    #[test]
    fn check_source_validators_records_the_skip_when_the_source_carries_no_spec() {
        // The source carries no `.spec` file: the check skips —
        // but the skip is recorded on the filing, not just logged,
        // so a clean pass never hides a check that never ran.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/devel:languages:python/foo",
            "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo-2.0.tar.gz\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/></directory>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        filing.check_source_validators(&factory_payload()).unwrap();
        assert!(filing.validator_findings().is_empty());
        assert_eq!(
            filing.validator_skipped(),
            vec![
                "skipped: source-vs-base validators: no .spec file in devel:languages:python/foo"
                    .to_string()
            ]
        );
    }

    #[test]
    fn check_source_validators_clears_the_report_between_filings() {
        // A reused filing reports each filing's own outcome: the
        // first filing warns about a dropped holder, the second
        // finds no source package — the findings clear and the
        // skip records the second filing, not the first.
        let http = validator_http(
            "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
            "# Copyright (c) 2016 Ioda-Net Sàrl … Bruno Friedmann\n# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n",
        )
        .with_get_error(
            "https://api.opensuse.org/source/home:alice/bar",
            ErrorKind::NotFound,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        filing.check_source_validators(&factory_payload()).unwrap();
        assert_eq!(filing.validator_findings().len(), 1);
        let missing = SrPayload::new(
            "home:alice",
            "bar",
            "openSUSE:Factory",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap()
        .without_cleanup();
        filing.check_source_validators(&missing).unwrap();
        assert!(filing.validator_findings().is_empty());
        assert_eq!(
            filing.validator_skipped(),
            vec!["skipped: source-vs-base validators: no package home:alice/bar".to_string()]
        );
    }

    #[test]
    fn spec_requires_propagates_a_transient_listing_failure_when_unioning() {
        // The package-named spec reads, but the listing for the
        // union fails with a 5xx: the check must fail, not
        // silently check the single spec — a second spec could
        // carry a new dep the filing would then skip.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                ErrorKind::ServerError,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .spec_requires("devel:languages:python", "foo")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
    }

    #[test]
    fn spec_requires_skips_the_union_when_the_listing_404s_after_the_spec_read() {
        // The package-named spec reads, but the package is gone
        // by the time the listing runs: the check stays on the
        // spec already read instead of failing the filing.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                ErrorKind::NotFound,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let info = filing
            .spec_requires("devel:languages:python", "foo")
            .unwrap()
            .unwrap();
        assert_eq!(info.name.as_deref(), Some("foo"));
        assert_eq!(info.requires, ["bar"]);
    }

    #[test]
    fn spec_requires_pins_the_second_specs_own_name_macros_in_the_union() {
        // The second spec has a differing Name: and its own
        // `%{name}` / `%name` deps: each spec's macros pin to
        // its own name first, so the union carries bar-extra
        // and bar-tools — not foo-extra and foo-tools.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: one\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"bar.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.spec\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/bar.spec",
                "Name: bar\nVersion: 2.0\nRequires: %{name}-extra\nRequires: %name-tools\n",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let info = filing
            .spec_requires("devel:languages:python", "foo")
            .unwrap()
            .unwrap();
        assert_eq!(info.name.as_deref(), Some("foo"));
        assert_eq!(info.requires, ["one", "bar-extra", "bar-tools"]);
        assert_eq!(info.other_names, ["bar"]);
    }

    #[test]
    fn missing_dep_allowed_by_flag_files() {
        // The same missing dep as the refusal, but named on the
        // filing: the check passes it and the filing proceeds.
        let http = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='devel:languages:python'",
                "source/@package='foo'",
                "target/@project='openSUSE:Factory'",
                "target/@package='foo'",
            ],
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: baz\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW_DEP,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry)
            .with_allowed_missing_factory_deps(&["baz".to_string()]);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
        // Seven reads without the validator check, plus the two
        // directory listings the source-vs-base check re-reads —
        // the spec and `.changes` reads ride the byte route.
        assert_eq!(http.get_calls().len(), 9);
        // The allowed dep costs no Factory read: it is filtered
        // before probing, so no meta read for it ever runs.
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.ends_with("openSUSE:Factory/baz/_meta")),
            "{:?}",
            http.get_calls()
        );
    }

    #[test]
    fn new_dep_on_one_multi_dep_line_refuses() {
        // The source adds `Requires: bar, baz` on ONE line: both
        // deps are parsed, not just the first — baz is new and
        // missing from Factory, so the filing is refused before
        // anything is filed. (A whole-line read would have filed:
        // `bar,` fails the name check and `baz` would never have
        // been seen.)
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar, baz\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("`baz`"), "{}", err.context);
        assert!(!err.context.contains("`bar`"), "{}", err.context);
        assert!(http.post_calls().is_empty());
        // The devel check read the target meta, the scmsync check
        // read the target project meta, the version guard read both
        // specs, the open-request search ran, the new-dependency
        // check read both specs and listed both packages, then
        // the Factory meta read for the new dep on the line ran —
        // `bar` is already in the target, so it is never read.
        assert_eq!(http.get_calls().len(), 7);
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.ends_with("openSUSE:Factory/bar/_meta")),
            "{:?}",
            http.get_calls()
        );
        assert!(
            http.get_calls()
                .iter()
                .any(|(url, _)| url.ends_with("openSUSE:Factory/baz/_meta")),
            "{:?}",
            http.get_calls()
        );
    }

    #[test]
    fn new_dep_on_one_space_separated_line_refuses() {
        // The same, space-separated with a version operator:
        // `Requires: bar baz >= 2.0` names both deps.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar baz >= 2.0\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
                "<package name=\"bar\" project=\"openSUSE:Factory\"/>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("`baz`"), "{}", err.context);
        assert!(http.post_calls().is_empty());
        // The devel check read the target meta, the scmsync check
        // read the target project meta, the version guard read both
        // specs, the open-request search ran, the new-dependency
        // check read both specs and listed both packages, then
        // the Factory meta read for the new dep ran.
        assert_eq!(http.get_calls().len(), 7);
    }

    #[test]
    fn bare_soname_dep_is_exempt() {
        // A bare soname with no `()(64bit)` qualifier is a
        // capability, not a package: the check exempts it like any
        // other capability, so the filing proceeds with no Factory
        // read for it.
        let http = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='devel:languages:python'",
                "source/@package='foo'",
                "target/@project='openSUSE:Factory'",
                "target/@package='foo'",
            ],
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: libfoo.so.1\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW_DEP,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 9);
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.contains("libfoo.so.1")),
            "{:?}",
            http.get_calls()
        );
    }

    #[test]
    fn guarded_dep_refusal_names_the_if_block() {
        // A dep under `%if` is checked as if the condition held,
        // but the refusal says so — the filer can tell a
        // conditional dep from a real miss and allow it.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n%if %{defined sle_version}\nRequires: baz\n%endif\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("`baz` (inside a `%if` block)"),
            "{}",
            err.context
        );
        assert!(
            err.context.contains("conditions are not evaluated"),
            "{}",
            err.context
        );
        assert!(
            err.context.contains("--allow-missing-factory-dep baz"),
            "{}",
            err.context
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn no_new_dep_makes_no_factory_read() {
        // Source and target carry the same hard dep: the check
        // finds nothing new and reads no Factory meta.
        let http = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='devel:languages:python'",
                "source/@package='foo'",
                "target/@project='openSUSE:Factory'",
                "target/@package='foo'",
            ],
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: shared-dep\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW_DEP,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: shared-dep\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 9);
        // The only Factory meta reads are the devel check target
        // meta read and the scmsync check project meta read: no
        // Factory meta read runs for a dep.
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.contains("/_meta")
                    && !url.ends_with("openSUSE:Factory/foo/_meta")
                    && !url.ends_with("openSUSE:Factory/_meta")),
            "no Factory dep read: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn self_provided_new_dep_not_checked() {
        // The source adds `Requires: %{name}-lang` for a new
        // `-lang` subpackage named `%package -n %{name}-lang`: the
        // submitted package provides it itself, so no Factory read
        // runs.
        let http = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='devel:languages:python'",
                "source/@package='foo'",
                "target/@project='openSUSE:Factory'",
                "target/@package='foo'",
            ],
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: %{name}-lang\n%package -n %{name}-lang\nSummary: lang\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW_DEP,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 9);
        // The only Factory meta reads are the devel check target
        // meta read and the scmsync check project meta read: no
        // Factory meta read runs for the own subpackage.
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.contains("/_meta")
                    && !url.ends_with("openSUSE:Factory/foo/_meta")
                    && !url.ends_with("openSUSE:Factory/_meta")),
            "no Factory dep read: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn non_package_deps_not_checked() {
        // New capability, file and boolean deps name no package:
        // the check skips them and reads no Factory meta.
        let http = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='devel:languages:python'",
                "source/@package='foo'",
                "target/@project='openSUSE:Factory'",
                "target/@package='foo'",
            ],
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: pkgconfig(libfoo)\nRequires: /usr/bin/foo\nRequires: (a or b)\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW_DEP,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 9);
        // The only Factory meta reads are the devel check target
        // meta read and the scmsync check project meta read: no
        // Factory meta read runs for a dep.
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.contains("/_meta")
                    && !url.ends_with("openSUSE:Factory/foo/_meta")
                    && !url.ends_with("openSUSE:Factory/_meta")),
            "no Factory dep read: {:?}",
            http.get_calls()
        );
    }

    #[test]
    fn source_without_spec_skips_check() {
        // The source carries no spec file: there is nothing to
        // diff, so the check is off and the filing proceeds.
        let http = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='devel:languages:python'",
                "source/@package='foo'",
                "target/@project='openSUSE:Factory'",
                "target/@package='foo'",
            ],
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get_error("https://api.opensuse.org/source/devel:languages:python/foo/foo.spec", ErrorKind::NotFound)
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo-2.0.tar.gz\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo?expand=1",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo-2.0.tar.gz\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
        // The devel check read the target meta, the scmsync check
        // read the target project meta, the version guard read the
        // source spec and the expanded listing, the open-request
        // search ran, then the new-dependency check read the missing
        // source spec and the source listing — and the validator
        // check re-read the plain source listing, so the skip
        // returns before the target spec is read.
        assert_eq!(http.get_calls().len(), 7);
    }

    #[test]
    fn new_package_checks_every_dep() {
        // The target package does not exist yet: every source hard
        // dep is new, and the missing one refuses the filing.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: baz\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo?expand=1",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
                "<package name=\"bar\" project=\"openSUSE:Factory\"/>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("`baz`"), "{}", err.context);
        assert!(!err.context.contains("`bar`"), "{}", err.context);
        assert!(http.post_calls().is_empty());
        // The devel check read the target meta (no target package
        // yet) and probed the target project to tell a missing
        // package from a missing project, the scmsync check read the
        // target project meta, the version guard read the source
        // spec, the missing target spec and the expanded listing,
        // the open-request search ran, the new-dependency check read
        // the source spec and its listing, the missing target spec
        // and listing, then the two Factory meta reads ran.
        assert_eq!(http.get_calls().len(), 9);
    }

    #[test]
    fn non_factory_target_skips_the_check() {
        // A filing to a devel project is never refused for a dep
        // correctly absent from Factory: the new-dependency check
        // runs on Factory targets only, so it reads no spec here —
        // the version guard spec reads are the only ones.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
        // The Factory-record check read the Factory package meta,
        // the scmsync check read the target project meta, the
        // version guard read both specs, then the open-request
        // search ran: the new-dependency check itself reads
        // nothing.
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 7);
    }

    #[test]
    fn allowed_dep_transient_factory_error_does_not_fail_filing() {
        // An allowed dep is filtered before probing, so a transient
        // Factory error on it cannot fail the filing — and the probe
        // never runs at all, error stub or not.
        let http = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='devel:languages:python'",
                "source/@package='foo'",
                "target/@project='openSUSE:Factory'",
                "target/@package='foo'",
            ],
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: baz\nRequires: qux\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW_DEP,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                ErrorKind::ServerError,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/qux/_meta",
                "<package name=\"qux\" project=\"openSUSE:Factory\"/>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry)
            .with_allowed_missing_factory_deps(&["baz".to_string()]);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.ends_with("openSUSE:Factory/baz/_meta")),
            "{:?}",
            http.get_calls()
        );
    }

    #[test]
    fn mixed_spacing_version_dep_refuses_the_package_only() {
        // `Requires: bar>= 2.0` names the package `bar`: the
        // version is its constraint, never a dep of its own — the
        // refusal names `bar` and never `2.0`.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar>= 2.0\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("`bar`"), "{}", err.context);
        assert!(!err.context.contains("`2.0`"), "{}", err.context);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn package_flag_file_value_is_not_a_subpackage() {
        // `%package -f foo.lang devel` names the `devel`
        // subpackage: the file list is `-f`'s value, never a name —
        // so `Requires: foo-devel` is self-provided, not refused.
        let http = FakeHttp::new();
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='devel:languages:python'",
                "source/@package='foo'",
                "target/@project='openSUSE:Factory'",
                "target/@package='foo'",
            ],
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: foo-devel\n%package -f foo.lang devel\nSummary: devel\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW_DEP,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/><entry name=\"foo.changes\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url.contains("openSUSE:Factory/foo-devel")),
            "{:?}",
            http.get_calls()
        );
    }

    #[test]
    fn spec_fallback_reads_the_next_listed_spec() {
        // `<package>.spec` is missing but the listing advertises
        // another spec: the check reads that one instead of
        // skipping — its new dep is refused.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"other.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo?expand=1",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"other.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/other.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: baz\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("`baz`"), "{}", err.context);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn spec_fallback_propagates_when_no_listed_spec_reads() {
        // The listing advertises a spec that cannot be read either:
        // the failure propagates instead of reading as no spec.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("devel:languages:python", "foo", "openSUSE:Factory", "foo")
            .unwrap();
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"other.spec\"/></directory>",
            )
            // The version guard expanded listing carries no spec,
            // so the guard skips and the failure under test comes
            // from the listing fallback of the new-dependency check.
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo?expand=1",
                "<directory name=\"devel:languages:python/foo\"></directory>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/other.spec",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>openSUSE Factory</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let http = http.with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn dep_package_name_parses_plain_and_versioned() {
        assert_eq!(dep_package_name("bar", None).as_deref(), Some("bar"));
        assert_eq!(dep_package_name("bar >= 1.0", None).as_deref(), Some("bar"));
        assert_eq!(dep_package_name("bar = 1.0", None).as_deref(), Some("bar"));
        assert_eq!(dep_package_name("bar>=1.0", None).as_deref(), Some("bar"));
    }

    #[test]
    fn dep_package_name_skips_non_package_deps() {
        assert_eq!(dep_package_name("(foo or bar)", None), None);
        assert_eq!(dep_package_name("/usr/bin/foo", None), None);
        assert_eq!(dep_package_name("pkgconfig(foo)", None), None);
        assert_eq!(dep_package_name("libfoo.so.1()(64bit)", None), None);
        assert_eq!(dep_package_name("perl(Foo::Bar)", None), None);
        assert_eq!(dep_package_name("%{foo}-bar", Some("foo")), None);
        assert_eq!(dep_package_name("", None), None);
    }

    #[test]
    fn dep_package_name_expands_name_macro() {
        assert_eq!(
            dep_package_name("%{name}-lang", Some("foo")).as_deref(),
            Some("foo-lang")
        );
        assert_eq!(
            dep_package_name("%name-doc", Some("foo")).as_deref(),
            Some("foo-doc")
        );
        // No spec name: the macro does not resolve.
        assert_eq!(dep_package_name("%{name}-lang", None), None);
    }

    #[test]
    fn dep_package_name_expands_only_standalone_name_macro() {
        // A bare `%name` at the end or before a separator expands.
        assert_eq!(
            dep_package_name("%name", Some("foo")).as_deref(),
            Some("foo")
        );
        assert_eq!(
            dep_package_name("%name-doc", Some("foo")).as_deref(),
            Some("foo-doc")
        );
        // A longer macro is a different macro, not this spec's name:
        // it stays unexpanded, so the dep names no package.
        assert_eq!(dep_package_name("%namedir", Some("foo")), None);
        assert_eq!(dep_package_name("%name2-doc", Some("foo")), None);
        assert_eq!(dep_package_name("%name_suffix", Some("foo")), None);
        // `%%name` is unchanged: the escaped percent survives and the
        // name still carries a `%`, so it names no package.
        assert_eq!(dep_package_name("%%name", Some("foo")), None);
    }

    #[test]
    fn new_hard_dep_names_diffs_by_name_not_value() {
        // A version bump of an existing dep is not new; a dep the
        // target lacks is new; a self-provided dep is not new.
        let source = parse_spec(
            "Name: foo\nVersion: 2.0\nRequires: bar >= 2.0\nRequires: baz\nRequires: %{name}-lang\n%package -n foo-lang\nSummary: lang\n",
        );
        let target = parse_spec("Name: foo\nVersion: 1.0\nRequires: bar >= 1.0\n");
        assert_eq!(
            new_hard_dep_names(&source, &target),
            vec![NewHardDep {
                name: "baz".to_string(),
                guarded: false
            }]
        );
    }

    #[test]
    fn new_hard_dep_names_expands_name_macro_in_subpackage_names() {
        // `%package -n %{name}-lang` is stored verbatim by the
        // parser while `Requires:` expands it: the own subpackage
        // is recognised either way.
        let source = parse_spec(
            "Name: foo\nVersion: 2.0\nRequires: %{name}-lang\nRequires: baz\n%package -n %{name}-lang\nSummary: lang\n",
        );
        let target = parse_spec("Name: foo\nVersion: 1.0\n");
        assert_eq!(
            new_hard_dep_names(&source, &target),
            vec![NewHardDep {
                name: "baz".to_string(),
                guarded: false
            }]
        );
    }

    #[test]
    fn new_hard_dep_names_counts_qualified_requires() {
        let source = parse_spec("Name: foo\nVersion: 2.0\nRequires(pre): coreutils\n");
        let target = parse_spec("Name: foo\nVersion: 1.0\n");
        assert_eq!(
            new_hard_dep_names(&source, &target),
            vec![NewHardDep {
                name: "coreutils".to_string(),
                guarded: false
            }]
        );
    }

    #[test]
    fn dep_package_names_splits_multi_dep_lines() {
        // One `Requires:` line can carry several deps, comma- or
        // space-separated, with version operators: every dep on the
        // line is named, never just the first.
        assert_eq!(
            dep_package_names("bar, baz", None),
            vec!["bar".to_string(), "baz".to_string()]
        );
        assert_eq!(
            dep_package_names("bar baz", None),
            vec!["bar".to_string(), "baz".to_string()]
        );
        assert_eq!(
            dep_package_names("bar >= 2.7, baz = 2.1", None),
            vec!["bar".to_string(), "baz".to_string()]
        );
        // Mixed spacing around the operator keeps the version with
        // its dep: `bar>= 2.0` names `bar`, never the version.
        assert_eq!(
            dep_package_names("bar>= 2.0", None),
            vec!["bar".to_string()]
        );
        assert_eq!(
            dep_package_names("bar >=2.0", None),
            vec!["bar".to_string()]
        );
        assert_eq!(dep_package_names("bar>=2.0", None), vec!["bar".to_string()]);
        assert_eq!(
            dep_package_names("bar, (foo or baz)", None),
            vec!["bar".to_string()]
        );
        assert_eq!(
            dep_package_names("libfoo.so.1()(64bit), bar", None),
            vec!["bar".to_string()]
        );
        // A comma or space inside a macro body never splits: the
        // whole macro is one expression, and it names no package
        // when it does not resolve.
        assert_eq!(
            dep_package_names("%{?foo:bar, baz}", None),
            Vec::<String>::new()
        );
        assert_eq!(
            dep_package_names("%{?foo:bar baz}", None),
            Vec::<String>::new()
        );
    }

    #[test]
    fn dep_package_names_treats_bare_macro_version_as_version() {
        // A version constraint that is itself a bare macro
        // (`Requires: bar >= %{version}`) groups with its dep:
        // the macro is the version, never a dep of its own — in
        // any spacing, and mixed with other deps.
        assert_eq!(
            dep_package_names("bar >= %{version}", None),
            vec!["bar".to_string()]
        );
        assert_eq!(
            dep_package_names("bar>=%{version}", None),
            vec!["bar".to_string()]
        );
        assert_eq!(
            dep_package_names("bar >=%{version}", None),
            vec!["bar".to_string()]
        );
        assert_eq!(
            dep_package_names("bar >= %{version}, baz", None),
            vec!["bar".to_string(), "baz".to_string()]
        );
    }

    #[test]
    fn dep_package_name_skips_bare_soname() {
        // A bare soname with no `()(64bit)` qualifier is a
        // capability, not a package: it names no package, like the
        // qualified form — while a plain `libfoo1` still parses.
        assert_eq!(dep_package_name("libfoo.so.1", None), None);
        assert_eq!(dep_package_name("libfoo.so", None), None);
        assert_eq!(dep_package_name("libfoo.so.1.2.3", None), None);
        assert_eq!(
            dep_package_name("libfoo1", None).as_deref(),
            Some("libfoo1")
        );
    }

    #[test]
    fn new_hard_dep_names_splits_multi_dep_lines() {
        let source =
            parse_spec("Name: foo\nVersion: 2.0\nRequires: bar, baz >= 2.0\nRequires: qux quux\n");
        let target = parse_spec("Name: foo\nVersion: 1.0\nRequires: bar\n");
        assert_eq!(
            new_hard_dep_names(&source, &target)
                .iter()
                .map(|dep| dep.name.as_str())
                .collect::<Vec<_>>(),
            vec!["baz", "quux", "qux"]
        );
    }

    #[test]
    fn new_hard_dep_names_exempts_provided_deps() {
        // A package that `Provides: baz` and `Requires: baz` is not
        // refused for it: the submission itself provides the dep.
        let source = parse_spec(
            "Name: foo\nVersion: 2.0\nProvides: baz = 2.0\nRequires: baz\nRequires: qux\n",
        );
        let target = parse_spec("Name: foo\nVersion: 1.0\n");
        assert_eq!(
            new_hard_dep_names(&source, &target)
                .iter()
                .map(|dep| dep.name.as_str())
                .collect::<Vec<_>>(),
            vec!["qux"]
        );
    }

    #[test]
    fn new_hard_dep_names_marks_if_guarded_deps() {
        // A dep under `%if` is new but guarded; a dep named by both
        // a guarded and an unguarded line counts as unguarded.
        let source = parse_spec(
            "Name: foo\nVersion: 2.0\n%if %{defined sle_version}\nRequires: guarded\n%endif\nRequires: guarded\nRequires: plain\n",
        );
        let target = parse_spec("Name: foo\nVersion: 1.0\n");
        assert_eq!(
            new_hard_dep_names(&source, &target),
            vec![
                NewHardDep {
                    name: "guarded".to_string(),
                    guarded: false
                },
                NewHardDep {
                    name: "plain".to_string(),
                    guarded: false
                },
            ]
        );
        let guarded_only = parse_spec(
            "Name: foo\nVersion: 2.0\n%if %{defined sle_version}\nRequires: guarded\n%endif\n",
        );
        assert_eq!(
            new_hard_dep_names(&guarded_only, &target),
            vec![NewHardDep {
                name: "guarded".to_string(),
                guarded: true
            }]
        );
    }

    #[test]
    fn file_live_factory_target_from_other_project_refuses() {
        // The recorded devel names another project: the filing is
        // refused before anything is filed.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:other\" package=\"foo\"/></package>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit devel:languages:python/foo to openSUSE:Factory: openSUSE:Factory/foo records devel devel:other/foo, not devel:languages:python/foo"
            ),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_factory_record_mismatch_remediation_names_neither_command_nor_file() {
        // The target meta records the source, so the target
        // check passes; the Factory record names another devel,
        // so the Factory-record check refuses. The git-backed
        // status was never probed at that site, so the
        // remediation names neither the change-devel command
        // nor the git file, and names the source package whose
        // status was checked, not the target.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:other/foo/_meta",
                "<package name=\"foo\" project=\"devel:other\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:third\" package=\"foo\"/></package>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = SrPayload::new(
            "devel:languages:python",
            "foo",
            "devel:other",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap()
        .without_cleanup();
        let err = filing.file(&payload).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "openSUSE:Factory/foo records devel devel:third/foo, not devel:other/foo"
            ),
            "{}",
            err.context
        );
        assert!(
            err.remediation().contains("could not be determined"),
            "remediation: {}",
            err.remediation()
        );
        assert!(
            err.remediation().contains("devel:other/foo"),
            "remediation: {}",
            err.remediation()
        );
        assert!(
            !err.remediation().contains("file-change-devel"),
            "remediation: {}",
            err.remediation()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_factory_target_hidden_target_refuses() {
        // The target exists but is hidden from the public endpoint:
        // the public read 404s while the authenticated read answers
        // with a devel naming another project. The check must run on
        // the authenticated read and refuse — a public read would
        // have treated the 404 as "no record yet" and filed.
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/public/source/openSUSE:Factory/foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:other\" package=\"foo\"/></package>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit devel:languages:python/foo to openSUSE:Factory: openSUSE:Factory/foo records devel devel:other/foo, not devel:languages:python/foo"
            ),
            "{}",
            err.context
        );
        // Only the authenticated endpoint was read, with
        // credentials; the public 404 never decided anything.
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                true
            )]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_factory_target_git_index_match_files() {
        // The target meta records no devel, but the git index maps
        // the package to the source: the submit files, and the
        // filed request carries no change-devel coordinates.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
        .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>Foo package</title></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "foo devel:languages:python\n",
            )
            .with_get(
                &factory_search_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_factory_target_git_index_mismatch_refuses() {
        // The target meta records no devel, but the git index maps
        // the package to another devel: the filing refuses, and the
        // refusal names the git file, never the change-devel
        // command.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>Foo package</title></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "foo devel:other\n",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit devel:languages:python/foo to openSUSE:Factory/foo: openSUSE:Factory/foo records devel devel:other/foo in pkgs/_meta/devel_packages, not devel:languages:python/foo"
            ),
            "{}",
            err.context
        );
        assert!(
            err.remediation.as_deref().unwrap_or("").contains(
                "the devel project of openSUSE:Factory/foo is maintained in openSUSE:Factory pkgs/_meta/devel_packages, not by a change_devel request"
            ),
            "{}",
            err.remediation.as_deref().unwrap_or("")
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_factory_target_without_recorded_devel_git_backed_source_names_the_git_file() {
        // The target records no devel and the git index carries no
        // mapping, but the source is git-backed: the submit files,
        // and the coordinates name the git file instead of the
        // change-devel command.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
        .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>Foo package</title></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                "<package name=\"foo\" project=\"devel:languages:python\"><scmsync>https://src.opensuse.org/openSUSE/foo#main</scmsync></package>",
            )
            .with_get(
                &factory_search_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: Some(
                    NoRecordedDevel::new(
                        "devel:languages:python",
                        "foo",
                        "openSUSE:Factory",
                        "foo",
                    )
                    .with_source_git_backed(Some(true))
                ),
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_factory_target_rename_refuses() {
        // The recorded devel project matches but the package does
        // not: a rename case must fail the 100% match.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"bar\"/></package>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit devel:languages:python/foo to openSUSE:Factory: openSUSE:Factory/foo records devel devel:languages:python/bar, not devel:languages:python/foo"
            ),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_factory_target_without_recorded_devel_files_with_coordinates() {
        // The target records no devel project at all: the submit is
        // allowed and the filed request carries the change-devel
        // coordinates. The git index carries no mapping for the
        // package either, and the source is not git-backed, so the
        // coordinates name the change-devel command.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
        .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>Foo package</title></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                "<package name=\"foo\" project=\"devel:languages:python\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get(
                &factory_search_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&factory_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: Some(
                    NoRecordedDevel::new(
                        "devel:languages:python",
                        "foo",
                        "openSUSE:Factory",
                        "foo",
                    )
                    .with_source_git_backed(Some(false))
                ),
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_dry_run_factory_target_without_recorded_devel_records_the_outcome() {
        // No devel recorded: the dry-run proceeds and the plan
        // records the outcome; the CLI renders the command. The
        // dry-run also runs the new-dependency check before the
        // plan prints, and both specs read clean.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>Foo package</title></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                "<package name=\"foo\" project=\"devel:languages:python\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            // The dry-run runs the new-dependency check before the
            // plan prints: both specs read (no Requires on either
            // side, so nothing is new) and the check passes.
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            );
        let http = http.with_get(
            &warnings_search_url("openSUSE:Factory", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = http
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = factory_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        assert!(http.post_calls().is_empty());
        assert_eq!(
            filing.no_recorded_devel(),
            Some(
                NoRecordedDevel::new("devel:languages:python", "foo", "openSUSE:Factory", "foo",)
                    .with_source_git_backed(Some(false))
            )
        );
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] open-pull-request warnings unavailable: no Gitea client wired in".to_string(),
                "[dry-run] would: file submit request for foo to openSUSE:Factory (unverified: dry-run does not check the scmsync target, source freshness, or open requests)".to_string(),
                "[dry-run] --- would-be submit request (dry-run) ---".to_string(),
                "[dry-run] source: devel:languages:python/foo".to_string(),
                "[dry-run] target: openSUSE:Factory/foo".to_string(),
                "[dry-run] description: Update foo to 2.0".to_string(),
                format!("[dry-run] changes entry: {}", payload.changes_entry()),
                format!("[dry-run] {}", payload.to_xml()),
                "[dry-run] --- end of would-be submit request ---".to_string(),
                "[dry-run] openSUSE:Factory/foo records no devel project for devel:languages:python/foo".to_string(),
                "[dry-run] would: supersede the open submit request from devel:languages:python/foo to openSUSE:Factory/foo with the new request".to_string(),
                "[dry-run] skipped: entry-author-matches-submitter: no submitter identity resolved — pass the resolved identity to compare the entry author against".to_string(),
                "[dry-run] skipped: version-downgrade: Tumbleweed targets allow downgrades — the rule never runs there".to_string(),
                "[dry-run] source has no _link".to_string(),
            ]
        );
    }

    #[test]
    fn no_recorded_devel_proposes_no_devel_for_home_sources() {
        assert_eq!(
            NoRecordedDevel::new("devel:tools", "rpmcrab", "openSUSE:Factory", "rpmcrab")
                .proposed_devel_project(),
            Some("devel:tools")
        );
        assert_eq!(
            NoRecordedDevel::new(
                "home:alice:branches:openSUSE:Factory",
                "foo",
                "openSUSE:Factory",
                "foo"
            )
            .proposed_devel_project(),
            None
        );
        assert_eq!(
            NoRecordedDevel::new("branches:foo", "foo", "openSUSE:Factory", "foo")
                .proposed_devel_project(),
            None
        );
    }

    #[test]
    fn file_live_factory_target_without_recorded_devel_from_home_names_no_proposed_devel() {
        // A home/branch source is not a devel project: the submit
        // is allowed, but the outcome proposes no devel.
        let payload = SrPayload::new(
            "home:scarabeus_iv:branches:openSUSE:Factory",
            "foo",
            "openSUSE:Factory",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        // The open-request search URL comes from the client, like
        // the other filing tests.
        let search_url = {
            let probe = FakeHttp::new();
            let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
            probe_obs
                .search_url_for_target(
                    "home:scarabeus_iv:branches:openSUSE:Factory",
                    "foo",
                    "openSUSE:Factory",
                    "foo",
                )
                .unwrap()
        };
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv:branches:openSUSE:Factory",
            "foo",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
        .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>Foo package</title></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"home:scarabeus_iv:branches:openSUSE:Factory\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:openSUSE:Factory/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get(
                &factory_search_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: Some(
                    NoRecordedDevel::new(
                        "home:scarabeus_iv:branches:openSUSE:Factory",
                        "foo",
                        "openSUSE:Factory",
                        "foo",
                    )
                    .with_source_git_backed(Some(false))
                ),
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_dry_run_factory_target_without_recorded_devel_from_home_names_no_proposed_devel() {
        let payload = SrPayload::new(
            "home:scarabeus_iv:branches:openSUSE:Factory",
            "foo",
            "openSUSE:Factory",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>Foo package</title></package>",
            )
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "bar devel:tools\n",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"home:scarabeus_iv:branches:openSUSE:Factory\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:openSUSE:Factory/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            // The dry-run runs the new-dependency check before the
            // plan prints: both specs read (no Requires on either
            // side, so nothing is new) and the check passes.
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:openSUSE:Factory/foo",
                "<directory name=\"home:scarabeus_iv:branches:openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            );
        let http = http.with_get(
            &warnings_search_url("openSUSE:Factory", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = http
            .with_get(
                "https://api.opensuse.org/source/home:scarabeus_iv:branches:openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        assert_eq!(filing.file(&payload).unwrap(), None);
        assert!(http.post_calls().is_empty());
        assert!(
            dry.plan().iter().any(|line| line
                == "[dry-run] openSUSE:Factory/foo records no devel project for home:scarabeus_iv:branches:openSUSE:Factory/foo"),
            "plan: {:?}",
            dry.plan()
        );
        assert_eq!(
            filing.no_recorded_devel(),
            Some(
                NoRecordedDevel::new(
                    "home:scarabeus_iv:branches:openSUSE:Factory",
                    "foo",
                    "openSUSE:Factory",
                    "foo",
                )
                .with_source_git_backed(Some(false))
            )
        );
    }

    #[test]
    fn file_dry_run_factory_target_verifies_recorded_devel() {
        // The dry-run verifies the Factory devel record before
        // printing the plan: the authenticated meta read runs, the
        // new-dependency check reads both specs, and the plan
        // records the verification.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            // The dry-run runs the new-dependency check before the
            // plan prints: both specs read (no Requires on either
            // side, so nothing is new) and the check passes.
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            );
        let http = http.with_get(
            &warnings_search_url("openSUSE:Factory", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = http
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = factory_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        // The authenticated meta read, both spec reads and both
        // package listings ran, then the validator check re-read
        // both listings: no search, no POST.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/devel:languages:python/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/devel:languages:python/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo".to_string(),
                    true
                ),
                (warnings_search_url("openSUSE:Factory", "foo"), true)
            ]
        );
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] open-pull-request warnings unavailable: no Gitea client wired in".to_string(),
                "[dry-run] would: file submit request for foo to openSUSE:Factory (unverified: dry-run does not check the scmsync target, source freshness, or open requests)".to_string(),
                "[dry-run] --- would-be submit request (dry-run) ---".to_string(),
                "[dry-run] source: devel:languages:python/foo".to_string(),
                "[dry-run] target: openSUSE:Factory/foo".to_string(),
                "[dry-run] description: Update foo to 2.0".to_string(),
                format!("[dry-run] changes entry: {}", payload.changes_entry()),
                format!("[dry-run] {}", payload.to_xml()),
                "[dry-run] --- end of would-be submit request ---".to_string(),
                "[dry-run] verified devel:languages:python/foo is the recorded devel project and package of openSUSE:Factory/foo".to_string(),
                "[dry-run] would: supersede the open submit request from devel:languages:python/foo to openSUSE:Factory/foo with the new request".to_string(),
                "[dry-run] skipped: entry-author-matches-submitter: no submitter identity resolved — pass the resolved identity to compare the entry author against".to_string(),
                "[dry-run] skipped: version-downgrade: Tumbleweed targets allow downgrades — the rule never runs there".to_string(),
                "[dry-run] source has no _link".to_string(),
            ]
        );
    }

    /// The dry-run http for a Factory filing whose source listing
    /// carries the given link XML: the Factory meta records the
    /// devel, both listings carry a spec and a `.changes` file,
    /// and the specs carry `%changelog` with matching changes
    /// files, so the validator check runs for real. A `_link`
    /// entry makes the validator check try the expanded listing,
    /// which 404s, so the check validates the link delta.
    fn link_status_http(link_xml: &str, link_entry: bool) -> FakeHttp {
        let link = if link_entry {
            "<entry name=\"_link\"/>"
        } else {
            ""
        };
        FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                &format!(
                    "<directory name=\"devel:languages:python/foo\">{link_xml}<entry name=\"foo.changes\"/><entry name=\"foo.spec\"/>{link}</directory>"
                ),
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                &warnings_search_url("openSUSE:Factory", "foo"),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo?expand=1",
                ErrorKind::NotFound,
            )
    }

    #[test]
    fn file_dry_run_reports_a_source_linking_to_the_target() {
        // The source links to the target: the plan names it and
        // the filing records it.
        let http = link_status_http(
            "<linkinfo project=\"openSUSE:Factory\" package=\"foo\"/>",
            false,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = factory_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        assert_eq!(
            filing.source_link_status(),
            Some(SourceLinkStatus::LinksToTarget)
        );
        assert!(
            dry.plan()
                .iter()
                .any(|line| line == "[dry-run] source links to the target"),
            "plan names the link to the target: {:?}",
            dry.plan()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_dry_run_reports_a_source_linking_elsewhere() {
        // The source links to another project: the plan names the
        // real target and the filing records it.
        let http = link_status_http("<linkinfo project=\"home:other\" package=\"foo\"/>", false);
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = factory_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        assert_eq!(
            filing.source_link_status(),
            Some(SourceLinkStatus::LinksElsewhere {
                project: "home:other".to_string(),
                package: "foo".to_string(),
            })
        );
        assert!(
            dry.plan()
                .iter()
                .any(|line| line == "[dry-run] source links to home:other/foo, not the target"),
            "plan names the other link target: {:?}",
            dry.plan()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_dry_run_reports_a_source_with_no_link() {
        // No linkinfo, no `_link` entry: the plan names the
        // missing link and the filing records it.
        let http = link_status_http("", false);
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = factory_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        assert_eq!(filing.source_link_status(), Some(SourceLinkStatus::NoLink));
        assert!(
            dry.plan()
                .iter()
                .any(|line| line == "[dry-run] source has no _link"),
            "plan names the missing link: {:?}",
            dry.plan()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_dry_run_reports_a_broken_source_link() {
        // The listing names a link target and an expansion error:
        // the error rides its own field, so the filing reports the
        // link as broken with the error, not as linking to the
        // target.
        let http = link_status_http(
            "<linkinfo project=\"openSUSE:Factory\" package=\"foo\" error=\"expansion failed: target not found\"/>",
            true,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = factory_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        assert_eq!(
            filing.source_link_status(),
            Some(SourceLinkStatus::LinkBroken {
                error: Some("expansion failed: target not found".to_string()),
            })
        );
        assert!(
            dry.plan().iter().any(|line| line
                == "[dry-run] source _link is broken: expansion failed: target not found"),
            "plan names the broken link: {:?}",
            dry.plan()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_dry_run_reports_a_link_without_a_resolvable_target() {
        // A `_link` entry with no linkinfo: the server cannot
        // resolve the link, so the filing reports it broken with
        // no error text.
        let http = link_status_http("", true);
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = factory_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        assert_eq!(
            filing.source_link_status(),
            Some(SourceLinkStatus::LinkBroken { error: None })
        );
        assert!(
            dry.plan()
                .iter()
                .any(|line| line == "[dry-run] source carries a _link the server cannot resolve"),
            "plan names the unresolvable link: {:?}",
            dry.plan()
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_dry_run_clears_the_link_status_of_a_prior_filing() {
        // A reused filing reports the new filing's link status,
        // never the previous filing's: the first filing links to
        // the target, the second has no source package, so its
        // status is none.
        let http = link_status_http(
            "<linkinfo project=\"openSUSE:Factory\" package=\"foo\"/>",
            false,
        )
        .with_get_error(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo",
            ErrorKind::NotFound,
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
            "<package name=\"foo\" project=\"devel:languages:python\"/>",
        )
        .with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        assert_eq!(filing.file(&factory_payload()).unwrap(), None);
        assert_eq!(
            filing.source_link_status(),
            Some(SourceLinkStatus::LinksToTarget)
        );
        assert_eq!(filing.file(&payload()).unwrap(), None);
        assert_eq!(filing.source_link_status(), None);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_dry_run_factory_target_with_missing_new_dep_refuses() {
        // The dry-run runs the new-dependency check before the plan
        // prints: a missing new dep refuses the filing, like the
        // live path - so the Gitea merge preflight, which runs the
        // forward in dry-run, catches the refusal before the
        // irreversible merge. The plan stays empty.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: baz\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                ErrorKind::NotFound,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context
                .contains("new hard dependency `baz` is not in openSUSE:Factory"),
            "{}",
            err.context
        );
        assert!(
            err.context.contains("--allow-missing-factory-dep baz"),
            "{}",
            err.context
        );
        assert!(http.post_calls().is_empty());
        assert!(dry.plan().is_empty());
        // The target-meta read, both spec reads, then the Factory
        // probe for the new dep - all authenticated.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/devel:languages:python/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta".to_string(),
                    true
                ),
            ]
        );
    }

    #[test]
    fn file_dry_run_factory_target_with_new_dep_present_in_factory_plans() {
        // A new dep that Factory already holds passes the dry-run
        // check: the plan prints "would file".
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: baz\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                "<package name=\"baz\" project=\"openSUSE:Factory\"><title>Baz package</title></package>",
            );
        let http = http.with_get(
            &warnings_search_url("openSUSE:Factory", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = http
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW_DEP,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = factory_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan()[0],
            "[dry-run] open-pull-request warnings unavailable: no Gitea client wired in"
                .to_string()
        );
        assert_eq!(
            dry.plan()[1],
            "[dry-run] would: file submit request for foo to openSUSE:Factory (unverified: dry-run does not check the scmsync target, source freshness, or open requests)".to_string()
        );
    }

    #[test]
    fn file_forward_dry_run_factory_target_with_missing_new_dep_refuses() {
        // The preflight path: a forward to Factory in dry-run runs
        // the same check, so the Gitea merge preflight catches the
        // refusal before the merge lands. The foreign-forward guard
        // runs first and finds nothing open.
        let guard_search = {
            let search = RequestSearch::new()
                .source_projects(vec!["devel:languages:python".to_string()])
                .source_packages(vec!["foo".to_string()])
                .target_projects(vec!["openSUSE:Factory".to_string()])
                .target_packages(vec!["foo".to_string()])
                .types(vec!["submit".to_string()])
                .states(vec![RequestState::New, RequestState::Review]);
            build_url(
                "https://api.opensuse.org",
                &["search", "request"],
                &[("match", &search.match_expr().unwrap())],
            )
        };
        let http = FakeHttp::new()
            .with_get(&guard_search, "<collection matches=\"0\"></collection>")
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: baz\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                ErrorKind::NotFound,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = SrPayload::new_forward(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            &ForwardLine::for_request(1, "alice").with_body(""),
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap()
        .without_cleanup();
        let err = filing.file_forward(&payload).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context
                .contains("new hard dependency `baz` is not in openSUSE:Factory"),
            "{}",
            err.context
        );
        assert!(http.post_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn file_dry_run_factory_target_with_missing_dep_allowed_by_flag_plans() {
        // The allow-list covers the dry-run check too: a named dep
        // costs no Factory read and the plan prints.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: baz\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n%changelog\n",
            );
        let http = http.with_get(
            &warnings_search_url("openSUSE:Factory", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = http
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW_DEP,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new())
            .with_allowed_missing_factory_deps(&["baz".to_string()]);
        let payload = factory_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan()[0],
            "[dry-run] open-pull-request warnings unavailable: no Gitea client wired in"
                .to_string()
        );
        assert_eq!(
            dry.plan()[1],
            "[dry-run] would: file submit request for foo to openSUSE:Factory (unverified: dry-run does not check the scmsync target, source freshness, or open requests)".to_string()
        );
    }

    #[test]
    fn file_dry_run_factory_target_with_bare_soname_dep_plans() {
        // A bare soname names no package: the dry-run check exempts
        // it like any other capability, so the plan prints.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\nRequires: libfoo.so.1\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRequires: bar\n%changelog\n",
            );
        let http = http.with_get(
            &warnings_search_url("openSUSE:Factory", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = http
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW_DEP,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = factory_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan()[0],
            "[dry-run] open-pull-request warnings unavailable: no Gitea client wired in"
                .to_string()
        );
        assert_eq!(
            dry.plan()[1],
            "[dry-run] would: file submit request for foo to openSUSE:Factory (unverified: dry-run does not check the scmsync target, source freshness, or open requests)".to_string()
        );
    }

    #[test]
    fn file_dry_run_factory_target_from_other_project_refuses() {
        // A dry-run refuses a Factory submission from a non-devel
        // source like the live path: the error surfaces before the
        // plan prints "would file", so the plan stays empty.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:other\" package=\"foo\"/></package>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit devel:languages:python/foo to openSUSE:Factory: openSUSE:Factory/foo records devel devel:other/foo, not devel:languages:python/foo"
            ),
            "{}",
            err.context
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                true
            )]
        );
        assert!(http.post_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn file_dry_run_factory_target_without_target_package_proceeds() {
        // No target package yet: the authenticated read 404s — the
        // probe finds the Factory project, so the dry-run proceeds,
        // recording that the first submission has no recorded devel
        // to check against.
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><title>Factory</title></project>",
            )
            // The dry-run runs the new-dependency check before the
            // plan prints: the source spec reads (no Requires, so
            // nothing is new) and the target spec reads as missing
            // - the package does not exist yet - so the check passes.
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n",
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                ErrorKind::NotFound,
            );
        let http = http.with_get(
            &warnings_search_url("openSUSE:Factory", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = factory_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/devel:languages:python/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/devel:languages:python/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo".to_string(),
                    true
                ),
                (warnings_search_url("openSUSE:Factory", "foo"), true)
            ]
        );
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] open-pull-request warnings unavailable: no Gitea client wired in".to_string(),
                "[dry-run] would: file submit request for foo to openSUSE:Factory (unverified: dry-run does not check the scmsync target, source freshness, or open requests)".to_string(),
                "[dry-run] --- would-be submit request (dry-run) ---".to_string(),
                "[dry-run] source: devel:languages:python/foo".to_string(),
                "[dry-run] target: openSUSE:Factory/foo".to_string(),
                "[dry-run] description: Update foo to 2.0".to_string(),
                format!("[dry-run] changes entry: {}", payload.changes_entry()),
                format!("[dry-run] {}", payload.to_xml()),
                "[dry-run] --- end of would-be submit request ---".to_string(),
                "[dry-run] openSUSE:Factory/foo has no package yet: first submission from devel:languages:python/foo proceeds".to_string(),
                "[dry-run] would: supersede the open submit request from devel:languages:python/foo to openSUSE:Factory/foo with the new request".to_string(),
                                "[dry-run] skipped: submission-carries-entry: no target given — pass --target-project/--target-package to compare".to_string(),
                "[dry-run] skipped: patches-mentioned-in-changelog: no target given — pass --target-project/--target-package to compare".to_string(),
                "[dry-run] skipped: entry-sequence: no target given — the newest-entry-vs-target check did not run".to_string(),
                "[dry-run] skipped: changes-file-format: no target given — the older-entries-unchanged check did not run".to_string(),
                "[dry-run] skipped: upstream-releases: no target given — pass --target-project/--target-package to compare".to_string(),
                "[dry-run] skipped: spec-change-coverage: no target given — pass --target-project/--target-package to compare".to_string(),
                "[dry-run] skipped: entry-claims-match-diff: no target given — pass --target-project/--target-package to compare".to_string(),
                "[dry-run] skipped: entry-author-matches-submitter: no submitter identity resolved — pass the resolved identity to compare the entry author against".to_string(),
                "[dry-run] skipped: version-downgrade: Tumbleweed targets allow downgrades — the rule never runs there".to_string(),
                "[dry-run] source has no _link".to_string(),
            ]
        );
    }

    #[test]
    fn file_dry_run_factory_target_without_credentials_fails_closed() {
        // No OBS credentials: the dry-run fails closed before any
        // request. An anonymous read would 404 on a hidden target
        // and read as "no record yet", so the check refuses to run
        // unauthenticated.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, Credentials::None).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.context.contains(
                "verifying the target devel record requires OBS credentials (GEECTL_OBS_APIKEY[_FILE] or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE])"
            ),
            "{}",
            err.context
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn file_live_factory_target_without_credentials_fails_closed() {
        // The same guard covers the live path: no credentials, no
        // request, a MissingCredentials naming the credential env vars.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, Credentials::None).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.context.contains(
                "verifying the target devel record requires OBS credentials (GEECTL_OBS_APIKEY[_FILE] or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE])"
            ),
            "{}",
            err.context
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_factory_target_rename_allow_files() {
        // The recorded devel names a different package than the
        // target, and the source is that package: the 100% match
        // holds on the source coordinates, so the filing proceeds.
        // The open-request search is scoped to this hop — source
        // package bar, target package foo — not the shared factory
        // helper's foo-to-foo hop.
        let search_url = {
            let probe = FakeHttp::new();
            ObsClient::with_credentials(&probe, basic_credentials())
                .unwrap()
                .search_url_for_target("devel:languages:python", "bar", "openSUSE:Factory", "foo")
                .unwrap()
        };
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "bar",
            "2.0",
            "openSUSE:Factory",
            "foo",
            "1.0",
        )
        .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"bar\"/></package>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        // A devel -> Factory filing keeps the devel package.
        let payload = SrPayload::new(
            "devel:languages:python",
            "bar",
            "openSUSE:Factory",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap()
        .without_cleanup();
        assert_eq!(
            filing.file(&payload).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_factory_target_meta_error_fails_closed() {
        // A non-NotFound error reading the target meta fails the
        // filing: nothing is filed on an unreadable record.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            ErrorKind::ServerError,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&factory_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn refile_live_factory_target_from_other_project_refuses() {
        // The refile path shares the filing path, so a Factory
        // refile from a non-devel source is refused before
        // anything is filed or superseded.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:other\" package=\"foo\"/></package>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.refile(&factory_payload(), "1398492").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context
                .contains("records devel devel:other/foo, not devel:languages:python/foo"),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn refile_dry_run_factory_target_verifies_recorded_devel() {
        // The refile dry-run verifies the Factory devel record
        // before printing the plan, like the file dry-run, and the
        // new-dependency check reads both specs first.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            // The dry-run runs the new-dependency check before the
            // plan prints: both specs read (no Requires on either
            // side, so nothing is new) and the check passes.
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo",
                "<directory name=\"openSUSE:Factory/foo\"><entry name=\"foo.changes\"/><entry name=\"foo.spec\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n%changelog\n",
            );
        let http = http.with_get(
            &warnings_search_url("openSUSE:Factory", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let http = http
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                FILING_CHANGES_NEW,
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.changes",
                FILING_CHANGES_BASE,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = factory_payload();
        assert_eq!(filing.refile(&payload, "1398492").unwrap(), None);
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/devel:languages:python/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/devel:languages:python/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo".to_string(),
                    true
                ),
                (warnings_search_url("openSUSE:Factory", "foo"), true)
            ]
        );
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] open-pull-request warnings unavailable: no Gitea client wired in".to_string(),
                "[dry-run] would: file submit request for foo to openSUSE:Factory (unverified: dry-run does not check the scmsync target, source freshness, or open requests)".to_string(),
                "[dry-run] --- would-be submit request (dry-run) ---".to_string(),
                "[dry-run] source: devel:languages:python/foo".to_string(),
                "[dry-run] target: openSUSE:Factory/foo".to_string(),
                "[dry-run] description: Update foo to 2.0".to_string(),
                format!("[dry-run] changes entry: {}", payload.changes_entry()),
                format!("[dry-run] {}", payload.to_xml()),
                "[dry-run] --- end of would-be submit request ---".to_string(),
                "[dry-run] verified devel:languages:python/foo is the recorded devel project and package of openSUSE:Factory/foo".to_string(),
                "[dry-run] would: supersede submit request 1398492 with the new request (unverified: dry-run does not check the old request is open for this target)".to_string(),
                "[dry-run] would: supersede all other open submit requests from devel:languages:python/foo to openSUSE:Factory/foo with the new request".to_string(),
                "[dry-run] skipped: entry-author-matches-submitter: no submitter identity resolved — pass the resolved identity to compare the entry author against".to_string(),
                "[dry-run] skipped: version-downgrade: Tumbleweed targets allow downgrades — the rule never runs there".to_string(),
                "[dry-run] source has no _link".to_string(),
            ]
        );
    }

    fn devel_payload() -> SrPayload {
        // A devel -> other-devel filing keeps the devel package:
        // cleanup from a non-home source is refused, so the helper
        // opts out.
        SrPayload::new(
            "devel:languages:python",
            "foo",
            "devel:other",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap()
        .without_cleanup()
    }

    fn devel_search_url() -> String {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        obs.search_url_for_target("devel:languages:python", "foo", "devel:other", "foo")
            .unwrap()
    }

    fn home_branch_payload() -> SrPayload {
        SrPayload::new(
            "home:scarabeus_iv:branches:devel:other",
            "foo",
            "devel:other",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap()
    }

    fn home_branch_search_url() -> String {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        obs.search_url_for_target(
            "home:scarabeus_iv:branches:devel:other",
            "foo",
            "devel:other",
            "foo",
        )
        .unwrap()
    }

    #[test]
    fn file_live_devel_target_from_recorded_devel_files() {
        // The source is the recorded devel project and package of
        // the target: the filing proceeds, like a Factory filing
        // from its recorded devel.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "devel:other",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:other/foo/_meta",
            "<package name=\"foo\" project=\"devel:other\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
        )
        .with_get(&devel_search_url(), "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&devel_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // The target check read the target package meta first,
        // then the scmsync guard read the target project meta,
        // then the version guard read both specs, then the
        // open-request search ran, then the filing POST.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/devel:other/foo/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                    true
                ),
                (warnings_search_url("devel:other", "foo"), true),
                (
                    "https://api.opensuse.org/source/devel:other/_meta".to_string(),
                    true
                ),


                (devel_search_url(), true),
                // The validator check's source and target
                // listing reads, before the post-create sweep.
                (
                    "https://api.opensuse.org/source/devel:languages:python/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/devel:other/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27submit%27%20and%20action%5Bsource%2F%40project%3D%27devel%3Alanguages%3Apython%27%20and%20source%2F%40package%3D%27foo%27%20and%20target%2F%40project%3D%27devel%3Aother%27%20and%20target%2F%40package%3D%27foo%27%5D".to_string(),
                    true
                )]
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_devel_target_from_other_project_refuses() {
        // The recorded devel names another project: the filing is
        // refused before anything is filed, like a Factory filing
        // from a non-devel source.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/devel:other/foo/_meta",
            "<package name=\"foo\" project=\"devel:other\"><devel project=\"devel:something\" package=\"foo\"/></package>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&devel_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit devel:languages:python/foo to devel:other: devel:other/foo records devel devel:something/foo, not devel:languages:python/foo"
            ),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_devel_target_rename_refuses() {
        // The recorded devel project matches but the package does
        // not: a rename case must fail the 100% match.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/devel:other/foo/_meta",
            "<package name=\"foo\" project=\"devel:other\"><devel project=\"devel:languages:python\" package=\"bar\"/></package>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&devel_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit devel:languages:python/foo to devel:other: devel:other/foo records devel devel:languages:python/bar, not devel:languages:python/foo"
            ),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_devel_target_without_recorded_devel_files() {
        // The target package records no devel, so the check
        // proceeds with nothing to verify against — and no
        // change-devel command is named for a non-Factory target.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "devel:other",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:other/foo/_meta",
            "<package name=\"foo\" project=\"devel:other\"></package>",
        )
        .with_get(
            &devel_search_url(),
            "<collection matches=\"0\"></collection>",
        )
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&devel_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 8);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_devel_target_without_target_package_files() {
        // No target package yet: the 404 probes the target project,
        // which exists, so the first submission proceeds. The
        // version guard finds no target package either, so there is
        // no version to compare against.
        // The post-create sweep re-reads the hop after the create.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='devel:languages:python'",
                "source/@package='foo'",
                "target/@project='devel:other'",
                "target/@package='foo'",
            ],
        );
        let http = with_factory_meta_recording_target(FakeHttp::new(), "devel:other", "foo")
            .with_get_error(
                "https://api.opensuse.org/source/devel:other/foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:other/_meta",
                "<project name=\"devel:other\"><title>Other</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                "Name: foo\nVersion: 2.0\nRelease: 1\n%changelog\n",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                "<directory name=\"devel:languages:python/foo\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                CHANGES_NEW,
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:other/foo/foo.spec",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:other/foo?expand=1",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:other/foo",
                ErrorKind::NotFound,
            )
            .with_get(
                &devel_search_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&devel_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // Target meta, project probe, Factory record read,
        // scmsync guard's project-meta read, version-guard spec
        // reads, open-request search, the validator check's
        // source and target listing reads — then the filing POST.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/devel:other/foo/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/devel:other/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                    true
                ),
                (warnings_search_url("devel:other", "foo"), true),
                (
                    "https://api.opensuse.org/source/devel:other/_meta".to_string(),
                    true
                ),
                (devel_search_url(), true),
                (
                    "https://api.opensuse.org/source/devel:languages:python/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/devel:other/foo".to_string(),
                    true
                ),
                (sweep_url, true)
            ]
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_devel_target_unknown_project_refuses() {
        // The target package 404s and the project probe 404s too:
        // a typo'd target project fails fast instead of proceeding
        // to search+POST as a first submission.
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/devel:other/foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:other/_meta",
                ErrorKind::NotFound,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&devel_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit devel:languages:python/foo to devel:other: target project devel:other does not exist"
            ),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_dry_run_devel_target_verifies_recorded_devel() {
        // The dry-run verifies the target devel record before
        // printing the plan: the authenticated meta read runs, and
        // the plan records the verification.
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:other",
            "foo",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:other/foo/_meta",
            "<package name=\"foo\" project=\"devel:other\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
        );
        let http = http.with_get_error(
            "https://api.opensuse.org/source/devel:languages:python/foo",
            ErrorKind::NotFound,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = devel_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        // The two authenticated meta reads ran - the target
        // record, then the Factory record - and the validator check
        // read the source listing between them and the warnings
        // search. No POST.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/devel:other/foo/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/devel:languages:python/foo".to_string(),
                    true
                ),
                (warnings_search_url("devel:other", "foo"), true)
            ]
        );
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] open-pull-request warnings unavailable: no Gitea client wired in".to_string(),
                "[dry-run] would: file submit request for foo to devel:other (unverified: dry-run does not check the scmsync target, source freshness, or open requests)".to_string(),
                "[dry-run] --- would-be submit request (dry-run) ---".to_string(),
                "[dry-run] source: devel:languages:python/foo".to_string(),
                "[dry-run] target: devel:other/foo".to_string(),
                "[dry-run] description: Update foo to 2.0".to_string(),
                format!("[dry-run] changes entry: {}", payload.changes_entry()),
                format!("[dry-run] {}", payload.to_xml()),
                "[dry-run] --- end of would-be submit request ---".to_string(),
                "[dry-run] verified devel:languages:python/foo is the recorded devel project and package of devel:other/foo".to_string(),
                "[dry-run] verified devel:other/foo is the recorded devel project and package of openSUSE:Factory/foo".to_string(),
                "[dry-run] would: supersede the open submit request from devel:languages:python/foo to devel:other/foo with the new request".to_string(),
                "[dry-run] skipped: source-vs-base validators: no package devel:languages:python/foo".to_string(),
            ]
        );
    }

    #[test]
    fn file_dry_run_devel_target_from_other_project_refuses() {
        // A dry-run refuses a filing from a non-devel source like
        // the live path: the error surfaces before the plan prints
        // "would file", so the plan stays empty.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/devel:other/foo/_meta",
            "<package name=\"foo\" project=\"devel:other\"><devel project=\"devel:something\" package=\"foo\"/></package>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let err = filing.file(&devel_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit devel:languages:python/foo to devel:other: devel:other/foo records devel devel:something/foo, not devel:languages:python/foo"
            ),
            "{}",
            err.context
        );
        assert_eq!(
            http.get_calls(),
            vec![(
                "https://api.opensuse.org/source/devel:other/foo/_meta".to_string(),
                true
            )]
        );
        assert!(http.post_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn file_dry_run_devel_target_without_target_package_proceeds() {
        // No target package yet: the authenticated read 404s, the
        // probe finds the target project, and the dry-run proceeds,
        // recording that the first submission has no recorded devel
        // to check against.
        let http = with_factory_meta_recording_target(FakeHttp::new(), "devel:other", "foo")
            .with_get_error(
                "https://api.opensuse.org/source/devel:other/foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:other/_meta",
                "<project name=\"devel:other\"><title>Other</title></project>",
            );
        let http = http.with_get_error(
            "https://api.opensuse.org/source/devel:languages:python/foo",
            ErrorKind::NotFound,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = devel_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/devel:other/foo/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/devel:other/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/devel:languages:python/foo".to_string(),
                    true
                ),
                (warnings_search_url("devel:other", "foo"), true)
            ]
        );
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] open-pull-request warnings unavailable: no Gitea client wired in".to_string(),
                "[dry-run] would: file submit request for foo to devel:other (unverified: dry-run does not check the scmsync target, source freshness, or open requests)".to_string(),
                "[dry-run] --- would-be submit request (dry-run) ---".to_string(),
                "[dry-run] source: devel:languages:python/foo".to_string(),
                "[dry-run] target: devel:other/foo".to_string(),
                "[dry-run] description: Update foo to 2.0".to_string(),
                format!("[dry-run] changes entry: {}", payload.changes_entry()),
                format!("[dry-run] {}", payload.to_xml()),
                "[dry-run] --- end of would-be submit request ---".to_string(),
                "[dry-run] devel:other/foo has no package yet: first submission from devel:languages:python/foo proceeds".to_string(),
                "[dry-run] verified devel:other/foo is the recorded devel project and package of openSUSE:Factory/foo".to_string(),
                "[dry-run] would: supersede the open submit request from devel:languages:python/foo to devel:other/foo with the new request".to_string(),
                "[dry-run] skipped: source-vs-base validators: no package devel:languages:python/foo".to_string(),
            ]
        );
    }

    #[test]
    fn file_dry_run_gitea_client_error_note_matches_flattened_skip() {
        // A multi-line Gitea client error: the skipped reason is
        // flattened for the JSON and the text, and the dry-run
        // note carries the same flattened line — not the raw
        // reason with its newline.
        let http = with_factory_meta_recording_target(FakeHttp::new(), "devel:other", "foo")
            .with_get_error(
                "https://api.opensuse.org/source/devel:other/foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get(
                "https://api.opensuse.org/source/devel:other/_meta",
                "<project name=\"devel:other\"><title>Other</title></project>",
            );
        let http = http.with_get_error(
            "https://api.opensuse.org/source/devel:languages:python/foo",
            ErrorKind::NotFound,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing =
            SrFiling::new(&obs, &dry, ValidatorRegistry::new()).with_gitea_client_error(Some(
                GeectlError::new(ErrorKind::AuthFailed, "bad token\nsecond line"),
            ));
        let payload = devel_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        let skipped = filing.open_submission_warnings_skipped();
        assert_eq!(skipped.len(), 1);
        assert!(!skipped[0].contains('\n'), "{skipped:?}");
        assert!(skipped[0].contains("bad token second line"), "{skipped:?}");
        assert_eq!(dry.plan()[0], format!("[dry-run] {}", skipped[0]));
    }

    #[test]
    fn file_dry_run_devel_target_unknown_project_refuses() {
        // The target package 404s and the project probe 404s too:
        // the dry-run refuses the typo'd target before the plan
        // prints "would file", so the plan stays empty.
        let http = FakeHttp::new()
            .with_get_error(
                "https://api.opensuse.org/source/devel:other/foo/_meta",
                ErrorKind::NotFound,
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:other/_meta",
                ErrorKind::NotFound,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let err = filing.file(&devel_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit devel:languages:python/foo to devel:other: target project devel:other does not exist"
            ),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.post_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn file_dry_run_devel_target_without_credentials_skips_verification() {
        // No OBS credentials: a non-Factory dry-run plans without
        // verifying — the check needs an authenticated read — and
        // the plan records the skip. A Factory dry-run still fails
        // closed (see the Factory tests).
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, Credentials::None).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = devel_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] open-submission warnings skipped: no OBS credentials in dry-run; the live filing names them".to_string(),
                "[dry-run] would: file submit request for foo to devel:other (unverified: dry-run does not check the scmsync target, source freshness, or open requests)".to_string(),
                "[dry-run] --- would-be submit request (dry-run) ---".to_string(),
                "[dry-run] source: devel:languages:python/foo".to_string(),
                "[dry-run] target: devel:other/foo".to_string(),
                "[dry-run] description: Update foo to 2.0".to_string(),
                format!("[dry-run] changes entry: {}", payload.changes_entry()),
                format!("[dry-run] {}", payload.to_xml()),
                "[dry-run] --- end of would-be submit request ---".to_string(),
                "[dry-run] target devel verification skipped: no OBS credentials in dry-run; the live filing verifies devel:other/foo first".to_string(),
                "[dry-run] would: supersede the open submit request from devel:languages:python/foo to devel:other/foo with the new request".to_string(),
                "[dry-run] skipped: source-vs-base validators: no OBS credentials in dry-run".to_string(),
            ]
        );
    }

    #[test]
    fn file_live_devel_target_without_credentials_fails_closed() {
        // The same guard covers the live path: a live filing could
        // not file without credentials anyway, so it fails closed
        // with a MissingCredentials naming the credential env vars.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, Credentials::None).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&devel_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.context.contains(
                "verifying the target devel record requires OBS credentials (GEECTL_OBS_APIKEY[_FILE] or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE])"
            ),
            "{}",
            err.context
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn refile_live_devel_target_from_other_project_refuses() {
        // The refile path shares the filing path, so a refile from
        // a non-devel source is refused before anything is filed
        // or superseded — and before the old request is read.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/devel:other/foo/_meta",
            "<package name=\"foo\" project=\"devel:other\"><devel project=\"devel:something\" package=\"foo\"/></package>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.refile(&devel_payload(), "1398492").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context
                .contains("records devel devel:something/foo, not devel:languages:python/foo"),
            "{}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_home_branch_to_devel_target_with_other_recorded_devel_files() {
        // A home/branch source can never equal a recorded devel, so
        // the check is skipped for a non-Factory target: the target
        // records another devel and the filing still proceeds — and
        // the target meta is never read. The stubbed record proves
        // the read would have refused.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv:branches:devel:other",
            "foo",
            "2.0",
            "devel:other",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:other/foo/_meta",
            "<package name=\"foo\" project=\"devel:other\"><devel project=\"devel:something\" package=\"foo\"/></package>",
        )
        .with_get(&home_branch_search_url(), "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&home_branch_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // The Factory record read ran first, then the scmsync
        // guard read the target project meta, then the version
        // guard read both specs, then the open-request search ran,
        // then the filing POST — the target package meta was never
        // read.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                    true
                ),
                (warnings_search_url("devel:other", "foo"), true),
                (
                    "https://api.opensuse.org/source/devel:other/_meta".to_string(),
                    true
                ),


                (home_branch_search_url(), true),
                // The validator check's source and target
                // listing reads, before the post-create sweep.
                (
                    "https://api.opensuse.org/source/home:scarabeus_iv:branches:devel:other/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/devel:other/foo".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27submit%27%20and%20action%5Bsource%2F%40project%3D%27home%3Ascarabeus_iv%3Abranches%3Adevel%3Aother%27%20and%20source%2F%40package%3D%27foo%27%20and%20target%2F%40project%3D%27devel%3Aother%27%20and%20target%2F%40package%3D%27foo%27%5D".to_string(),
                    true
                )]
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_dry_run_home_branch_to_devel_target_skips_verification() {
        // The dry-run plans a home/branch filing to a non-Factory
        // target without reading the target meta: the plan records
        // the skipped verification instead of a refusal.
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:other",
            "foo",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:other/foo/_meta",
            "<package name=\"foo\" project=\"devel:other\"><devel project=\"devel:something\" package=\"foo\"/></package>",
        );
        let http = http.with_get_error(
            "https://api.opensuse.org/source/home:scarabeus_iv:branches:devel:other/foo",
            ErrorKind::NotFound,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = home_branch_payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        // Only the Factory record read ran: the target-meta
        // check is skipped for a home/branch source, and the
        // stubbed target record proves the read would have
        // refused — it never ran.
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/home:scarabeus_iv:branches:devel:other/foo"
                        .to_string(),
                    true
                ),
                (warnings_search_url("devel:other", "foo"), true)
            ]
        );
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] open-pull-request warnings unavailable: no Gitea client wired in".to_string(),
                "[dry-run] would: file submit request for foo to devel:other (unverified: dry-run does not check the scmsync target, source freshness, or open requests)".to_string(),
                "[dry-run] --- would-be submit request (dry-run) ---".to_string(),
                "[dry-run] source: home:scarabeus_iv:branches:devel:other/foo".to_string(),
                "[dry-run] target: devel:other/foo".to_string(),
                "[dry-run] description: Update foo to 2.0".to_string(),
                format!("[dry-run] changes entry: {}", payload.changes_entry()),
                format!("[dry-run] {}", payload.to_xml()),
                "[dry-run] --- end of would-be submit request ---".to_string(),
                "[dry-run] target devel verification skipped: home:scarabeus_iv:branches:devel:other/foo is a home/branch project, not a devel project".to_string(),
                "[dry-run] verified devel:other/foo is the recorded devel project and package of openSUSE:Factory/foo".to_string(),
                "[dry-run] would: supersede the open submit request from home:scarabeus_iv:branches:devel:other/foo to devel:other/foo with the new request".to_string(),
                "[dry-run] skipped: source-vs-base validators: no package home:scarabeus_iv:branches:devel:other/foo".to_string(),
            ]
        );
    }

    #[test]
    fn file_live_factory_record_from_other_project_refuses() {
        // The target records the source as its devel, but the
        // Factory record names another project: the Factory-record
        // arm refuses before anything is filed, naming the rule.
        // The git-backed status was never probed at that site,
        // so the remediation names neither the change-devel
        // command nor the git file.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:other/foo/_meta",
                "<package name=\"foo\" project=\"devel:other\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:something\" package=\"foo\"/></package>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&devel_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit devel:languages:python/foo to devel:other/foo: openSUSE:Factory/foo records devel devel:something/foo, not devel:other/foo"
            ),
            "{}",
            err.context
        );
        assert!(
            err.remediation
                .as_deref()
                .unwrap_or("")
                .contains("could not be determined"),
            "{err:?}"
        );
        assert!(
            err.remediation
                .as_deref()
                .unwrap_or("")
                .contains("devel:other/foo"),
            "{err:?}"
        );
        assert!(
            !err.remediation
                .as_deref()
                .unwrap_or("")
                .contains("file-change-devel"),
            "{err:?}"
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_factory_record_rename_refuses() {
        // The Factory record names the target project but another
        // package: a rename case must fail the 100% match, like
        // the target-meta arm.
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:other/foo/_meta",
                "<package name=\"foo\" project=\"devel:other\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:other\" package=\"bar\"/></package>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&devel_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit devel:languages:python/foo to devel:other/foo: openSUSE:Factory/foo records devel devel:other/bar, not devel:other/foo"
            ),
            "{}",
            err.context
        );
        assert!(
            err.remediation
                .as_deref()
                .unwrap_or("")
                .contains("could not be determined"),
            "{err:?}"
        );
        assert!(
            err.remediation
                .as_deref()
                .unwrap_or("")
                .contains("devel:other/foo"),
            "{err:?}"
        );
        assert!(
            !err.remediation
                .as_deref()
                .unwrap_or("")
                .contains("file-change-devel"),
            "{err:?}"
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_factory_record_without_recorded_devel_files() {
        // The Factory record names no devel at all: the filing
        // proceeds and the filed request carries the change-devel
        // coordinates naming the target as the proposed devel.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "devel:other",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:other/foo/_meta",
            "<package name=\"foo\" project=\"devel:other\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
        )
        .with_get_error(
            "https://api.opensuse.org/source/devel:other/foo/_scmsync.obsinfo",
            ErrorKind::NotFound,
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>Foo package</title></package>",
        )
        .with_get(
            crate::obs::devel_packages::DEVEL_PACKAGES_URL,
            "qux devel:tools\n",
        )
        .with_get(&devel_search_url(), "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&devel_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: Some(
                    NoRecordedDevel::new("devel:other", "foo", "openSUSE:Factory", "foo",)
                        .with_source_git_backed(Some(false))
                ),
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 11);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_factory_record_without_factory_package_files() {
        // No Factory package yet: the authenticated read 404s, so
        // there is no record to contradict the target and the
        // first submission proceeds.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "devel:other",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:other/foo/_meta",
            "<package name=\"foo\" project=\"devel:other\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
        )
        .with_get_error(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            ErrorKind::NotFound,
        )
        .with_get(&devel_search_url(), "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&devel_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 8);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_factory_record_matches_files() {
        // The Factory record names the target as the devel: the
        // arm passes and the filing proceeds with nothing to
        // record.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
            "2.0",
            "devel:other",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:other/foo/_meta",
            "<package name=\"foo\" project=\"devel:other\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
        )
        .with_get(&devel_search_url(), "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&devel_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 8);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_factory_record_home_target_skips_verification() {
        // A home target can never be a devel project: even with a
        // Factory record naming another devel, the arm is skipped
        // and the filing proceeds — the Factory record is never
        // read.
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:alice", "foo", "home:bob", "foo")
            .unwrap();
        let payload = SrPayload::new(
            "home:alice",
            "foo",
            "home:bob",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:alice",
            "foo",
            "2.0",
            "home:bob",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/home:bob/_meta",
            "<project name=\"home:bob\"><title>Bob</title></project>",
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:other\" package=\"foo\"/></package>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 6);
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url == "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta"),
            "the Factory record was read: {:?}",
            http.get_calls()
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_factory_record_leap_target_skips_verification() {
        // A Leap target can never be a devel project either: the
        // arm is skipped even with a Factory record naming another
        // devel, and the filing proceeds without reading it.
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:alice", "foo", "openSUSE:Leap:15.6", "foo")
            .unwrap();
        let payload = SrPayload::new(
            "home:alice",
            "foo",
            "openSUSE:Leap:15.6",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:alice",
            "foo",
            "2.0",
            "openSUSE:Leap:15.6",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Leap:15.6/_meta",
            "<project name=\"openSUSE:Leap:15.6\"><title>Leap 15.6</title></project>",
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:other\" package=\"foo\"/></package>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 6);
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url == "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta"),
            "the Factory record was read: {:?}",
            http.get_calls()
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_factory_record_staging_target_skips_verification() {
        // A staging project can never be a devel project either:
        // the arm is skipped even with a Factory record naming
        // another devel, and the filing proceeds without reading
        // it.
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:alice", "foo", "openSUSE:Factory:Staging:A", "foo")
            .unwrap();
        let payload = SrPayload::new(
            "home:alice",
            "foo",
            "openSUSE:Factory:Staging:A",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:alice",
            "foo",
            "2.0",
            "openSUSE:Factory:Staging:A",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory:Staging:A/_meta",
            "<project name=\"openSUSE:Factory:Staging:A\"><title>Staging A</title></project>",
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:other\" package=\"foo\"/></package>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 6);
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url == "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta"),
            "the Factory record was read: {:?}",
            http.get_calls()
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_staging_target_with_devel_source_skips_verification() {
        // A staging project can never be a devel project, so
        // the target check is skipped even for a devel source:
        // the target meta is never read, and a record naming
        // another devel cannot refuse the filing.
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("devel:tools", "foo", "openSUSE:Factory:Staging:A", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "devel:tools",
            "foo",
            "2.0",
            "openSUSE:Factory:Staging:A",
            "foo",
            "1.0",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory:Staging:A/_meta",
            "<project name=\"openSUSE:Factory:Staging:A\"></project>",
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:other\" package=\"foo\"/></package>",
        )
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = SrPayload::new(
            "devel:tools",
            "foo",
            "openSUSE:Factory:Staging:A",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap()
        .without_cleanup();
        assert_eq!(
            filing.file(&payload).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert!(
            !http.get_calls().iter().any(|(url, _)| url
                == "https://api.opensuse.org/source/openSUSE:Factory:Staging:A/foo/_meta"),
            "the staging target meta was read: {:?}",
            http.get_calls()
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_factory_record_without_credentials_fails_closed() {
        // No OBS credentials: a live filing to a plausible devel
        // target fails closed at the Factory-record arm — the
        // target-meta check is skipped for a home source, so this
        // is the arm that refuses, with the credential env vars
        // named.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, Credentials::None).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.context.contains(
                "verifying the devel record requires OBS credentials (GEECTL_OBS_APIKEY[_FILE] or GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD[_FILE])"
            ),
            "{}",
            err.context
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_dry_run_factory_record_without_credentials_skips_verification() {
        // No OBS credentials in dry-run: the Factory-record arm is
        // skipped silently — the plan records only the target-meta
        // skip, and no read happens.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, Credentials::None).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = payload();
        assert_eq!(filing.file(&payload).unwrap(), None);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] open-submission warnings skipped: no OBS credentials in dry-run; the live filing names them".to_string(),
                "[dry-run] would: file submit request for foo to devel:languages:python (unverified: dry-run does not check the scmsync target, source freshness, or open requests)"
                    .to_string(),
                "[dry-run] --- would-be submit request (dry-run) ---".to_string(),
                "[dry-run] source: home:scarabeus_iv/foo".to_string(),
                "[dry-run] target: devel:languages:python/foo".to_string(),
                "[dry-run] description: Update foo to 2.0".to_string(),
                format!("[dry-run] changes entry: {}", payload.changes_entry()),
                format!("[dry-run] {}", payload.to_xml()),
                "[dry-run] --- end of would-be submit request ---".to_string(),
                "[dry-run] target devel verification skipped: home:scarabeus_iv/foo is a home/branch project, not a devel project".to_string(),
                "[dry-run] would: supersede the open submit request from home:scarabeus_iv/foo to devel:languages:python/foo with the new request"
                    .to_string(),
                    "[dry-run] skipped: source-vs-base validators: no OBS credentials in dry-run".to_string(),
            ]
        );
    }

    #[test]
    fn file_forward_factory_record_check_skipped() {
        // A forward skips the Factory-record check: the hop
        // resolution already verified the source against the link
        // parent's recorded devel, so even a Factory record naming
        // another devel does not refuse the forward — and the
        // record is never read.
        let probe = FakeHttp::new();
        let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
        let search_url = probe_obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:something\" package=\"foo\"/></package>",
        )
        .with_get(
            &forward_guard_search_url(),
            "<collection matches=\"0\"></collection>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file_forward(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 7);
        assert!(
            !http
                .get_calls()
                .iter()
                .any(|(url, _)| url == "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta"),
            "the Factory record was read: {:?}",
            http.get_calls()
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    /// A canned SCM head reader for the freshness tests: the
    /// expected head is fixed, so no Gitea read happens — the
    /// filing path reads only OBS.
    struct FakeScmHead {
        head: String,
    }

    impl ScmHead for FakeScmHead {
        fn expected_head_for_scmsync(&self, _scmsync: &str) -> Result<String, GeectlError> {
            Ok(self.head.clone())
        }
    }

    fn freshness_scm_head(head: &str) -> FakeScmHead {
        FakeScmHead {
            head: head.to_string(),
        }
    }

    /// A payload from a git-backed source: the real pair from the
    /// Gitea fixtures — `science/gsl` carries
    /// `adamm/gsl.git#factory`. The source is not a home project,
    /// so the payload opts out of cleanup: the freshness checks,
    /// not the source-update value, are what these tests exercise.
    fn git_backed_payload() -> SrPayload {
        SrPayload::new(
            "science",
            "gsl",
            "devel:languages:python",
            "gsl",
            "Update gsl to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap()
        .without_cleanup()
    }

    /// The open-request search URL for the git-backed payload's
    /// target package.
    fn gsl_search_url() -> String {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        obs.search_url_for_target("science", "gsl", "devel:languages:python", "gsl")
            .unwrap()
    }

    /// The `science/gsl` obsinfo body, shaped like the live file:
    /// the `commit:` line is the synced commit, `revision:` the
    /// tracked branch.
    fn gsl_obsinfo(commit: &str) -> String {
        format!(
            "mtime: 1774534342\ncommit: {commit}\nurl: https://src.opensuse.org/adamm/gsl.git\nrevision: factory\n"
        )
    }

    /// The `science/gsl` obsinfo commit observed live at
    /// implementation time.
    const GSL_HEAD: &str = "2ec4b574be01c905f83a91b026682b839cfce0521a5b24d164c818d54d0880ec";
    /// A different commit: the branch head when the OBS side lags.
    const OTHER_HEAD: &str = "abcdef1234567890abcdef1234567890abcdef12";

    fn gsl_source_meta() -> &'static str {
        "<package name=\"gsl\" project=\"science\"><scmsync>https://src.opensuse.org/adamm/gsl.git#factory</scmsync></package>"
    }

    #[test]
    fn file_live_stale_git_backed_source_refuses() {
        // The OBS side lags the git head: the filing is refused
        // before anything is filed, naming both SHAs and the
        // remedy. The reads run in order: target package meta,
        // Factory record, target project meta, source meta,
        // obsinfo (the synced commit) — the expected head is the
        // fake's, so no Gitea read happens.
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "gsl",
        )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/gsl/_meta",
                "<package name=\"gsl\" project=\"devel:languages:python\"></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/_meta",
                "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/science/gsl/_meta",
                gsl_source_meta(),
            )
            .with_get(
                "https://api.opensuse.org/source/science/gsl/_scmsync.obsinfo",
                &gsl_obsinfo(GSL_HEAD),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let head = freshness_scm_head(OTHER_HEAD);
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_scm_head(Some(&head));
        let err = filing.file(&git_backed_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit science/gsl to devel:languages:python/gsl: the OBS side has not synced the git head yet"
            ),
            "{}",
            err.context
        );
        assert!(err.context.contains(GSL_HEAD), "{}", err.context);
        assert!(err.context.contains(OTHER_HEAD), "{}", err.context);
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/devel:languages:python/gsl/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/gsl/_meta".to_string(),
                    true
                ),
                (warnings_search_url("devel:languages:python", "gsl"), true),
                (
                    "https://api.opensuse.org/source/devel:languages:python/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/science/gsl/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/science/gsl/_scmsync.obsinfo".to_string(),
                    true
                )
            ]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_current_git_backed_source_files() {
        // The OBS side carries the git head: the filing proceeds.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "science",
            "gsl",
            "2.0",
            "devel:languages:python",
            "gsl",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/gsl/_meta",
            "<package name=\"gsl\" project=\"devel:languages:python\"></package>",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
            "https://api.opensuse.org/source/science/gsl/_meta",
            gsl_source_meta(),
        )
        .with_get(
            "https://api.opensuse.org/source/science/gsl/_scmsync.obsinfo",
            &gsl_obsinfo(GSL_HEAD),
        )
        .with_get(&gsl_search_url(), "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let head = freshness_scm_head(GSL_HEAD);
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_scm_head(Some(&head));
        assert_eq!(
            filing.file(&git_backed_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::Checked,
            })
        );
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 10);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_current_git_backed_source_via_obsinfo_files() {
        // The source meta carries no `<scmsync>`, but the
        // `_scmsync.obsinfo` names the repo: the fallback detects
        // the git-backed source, the freshness check runs, and
        // the filing proceeds. The obsinfo is read once: the
        // fallback's body is reused for the `commit:` check.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "science",
            "gsl",
            "2.0",
            "devel:languages:python",
            "gsl",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/gsl/_meta",
            "<package name=\"gsl\" project=\"devel:languages:python\"></package>",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
            "https://api.opensuse.org/source/science/gsl/_meta",
            "<package name=\"gsl\" project=\"science\"></package>",
        )
        .with_get(
            "https://api.opensuse.org/source/science/gsl/_scmsync.obsinfo",
            &gsl_obsinfo(GSL_HEAD),
        )
        .with_get(&gsl_search_url(), "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let head = freshness_scm_head(GSL_HEAD);
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_scm_head(Some(&head));
        assert_eq!(
            filing.file(&git_backed_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::Checked,
            })
        );
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/devel:languages:python/gsl/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/gsl/_meta".to_string(),
                    true
                ),
                (warnings_search_url("devel:languages:python", "gsl"), true),
                (
                    "https://api.opensuse.org/source/devel:languages:python/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/science/gsl/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/science/gsl/_scmsync.obsinfo".to_string(),
                    true
                ),


                (gsl_search_url(), true),
                // The validator check's source and target
                // listing reads, before the post-create sweep.
                (
                    "https://api.opensuse.org/source/science/gsl".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/devel:languages:python/gsl".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27submit%27%20and%20action%5Bsource%2F%40project%3D%27science%27%20and%20source%2F%40package%3D%27gsl%27%20and%20target%2F%40project%3D%27devel%3Alanguages%3Apython%27%20and%20target%2F%40package%3D%27gsl%27%5D".to_string(),
                    true
                )]
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_obs_native_source_files_with_the_meta_and_obsinfo_reads() {
        // No `<scmsync>` on the source and no `_scmsync.obsinfo`:
        // not git-backed, so the freshness check costs the
        // source-meta read plus the obsinfo read, after the target
        // check read the target package meta and the scmsync guard
        // read the target project meta — plus the version-guard
        // spec reads — and the filing proceeds.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "science",
            "gsl",
            "2.0",
            "devel:languages:python",
            "gsl",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/gsl/_meta",
            "<package name=\"gsl\" project=\"devel:languages:python\"></package>",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
            "https://api.opensuse.org/source/science/gsl/_meta",
            "<package name=\"gsl\" project=\"science\"></package>",
        )
        .with_get_error(
            "https://api.opensuse.org/source/science/gsl/_scmsync.obsinfo",
            ErrorKind::NotFound,
        )
        .with_get(&gsl_search_url(), "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let head = freshness_scm_head(GSL_HEAD);
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_scm_head(Some(&head));
        assert_eq!(
            filing.file(&git_backed_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::NotGitBacked,
            })
        );
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 10);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_without_scm_head_files_as_before() {
        // No SCM head reader wired in: the freshness check is off
        // and reads nothing extra for it — the canned source meta is
        // never requested, so a git-backed source files exactly as
        // before, after the target check read the target package meta
        // and the scmsync guard read the target project meta.
        // The version guard still reads both specs.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "science",
            "gsl",
            "2.0",
            "devel:languages:python",
            "gsl",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/gsl/_meta",
            "<package name=\"gsl\" project=\"devel:languages:python\"></package>",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
            "https://api.opensuse.org/source/science/gsl/_meta",
            gsl_source_meta(),
        )
        .with_get(&gsl_search_url(), "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&git_backed_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 8);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_scm_head_resolver_stays_unresolved_for_obs_native_source() {
        // No `<scmsync>` on the source: the resolver is never
        // called, so a resolver that would fail still files — the
        // laziness the CLI wiring relies on. The fallback still
        // reads the obsinfo to confirm the source is not
        // git-backed, so the read is stubbed as a 404.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "science",
            "gsl",
            "2.0",
            "devel:languages:python",
            "gsl",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/gsl/_meta",
            "<package name=\"gsl\" project=\"devel:languages:python\"></package>",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
            "https://api.opensuse.org/source/science/gsl/_meta",
            "<package name=\"gsl\" project=\"science\"></package>",
        )
        .with_get_error(
            "https://api.opensuse.org/source/science/gsl/_scmsync.obsinfo",
            ErrorKind::NotFound,
        )
        .with_get(&gsl_search_url(), "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let resolved = Cell::new(false);
        let resolver = |_scmsync: &str| -> Result<Option<String>, GeectlError> {
            resolved.set(true);
            Ok(Some(GSL_HEAD.to_string()))
        };
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_scm_head_resolver(Some(&resolver));
        assert_eq!(
            filing.file(&git_backed_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::NotGitBacked,
            })
        );
        assert!(!resolved.get());
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 10);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_scm_head_resolver_resolves_for_git_backed_source() {
        // The source is git-backed: the resolver runs after the
        // source meta says `<scmsync>`, and the stale source
        // refuses — the resolver ran, and the filing read only OBS
        // plus the resolver's head.
        let http =
            with_factory_meta_recording_target(FakeHttp::new(), "devel:languages:python", "gsl")
                .with_get(
                    "https://api.opensuse.org/source/devel:languages:python/gsl/_meta",
                    "<package name=\"gsl\" project=\"devel:languages:python\"></package>",
                )
                .with_get(
                    "https://api.opensuse.org/source/science/gsl/_meta",
                    gsl_source_meta(),
                )
                .with_get(
                    "https://api.opensuse.org/source/science/gsl/_scmsync.obsinfo",
                    &gsl_obsinfo(GSL_HEAD),
                );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let resolved = Cell::new(false);
        let resolver = |_scmsync: &str| -> Result<Option<String>, GeectlError> {
            resolved.set(true);
            Ok(Some(OTHER_HEAD.to_string()))
        };
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_scm_head_resolver(Some(&resolver));
        let err = filing.file(&git_backed_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit science/gsl to devel:languages:python/gsl: the OBS side has not synced the git head yet"
            ),
            "{}",
            err.context
        );
        assert!(resolved.get());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_scm_head_resolver_without_head_files_as_before() {
        // The resolver resolves to no head: the freshness check is
        // off and the filing reads nothing extra for it — a git-backed
        // source files exactly as before, after the target check read
        // the target package meta and the scmsync guard read the
        // target project meta. The version guard still reads both specs.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "science",
            "gsl",
            "2.0",
            "devel:languages:python",
            "gsl",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/gsl/_meta",
            "<package name=\"gsl\" project=\"devel:languages:python\"></package>",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
            "https://api.opensuse.org/source/science/gsl/_meta",
            gsl_source_meta(),
        )
        .with_get(&gsl_search_url(), "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let resolver = |_scmsync: &str| -> Result<Option<String>, GeectlError> { Ok(None) };
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_scm_head_resolver(Some(&resolver));
        assert_eq!(
            filing.file(&git_backed_payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoToken,
            })
        );
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 9);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_scm_head_resolver_error_fails_the_filing() {
        // The source is git-backed and the resolver fails: the
        // filing fails with that error — the git-backed half of
        // the malformed-config rule — before any obsinfo read and
        // before anything is filed.
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "gsl",
        )
        .with_get(
                "https://api.opensuse.org/source/devel:languages:python/gsl/_meta",
                "<package name=\"gsl\" project=\"devel:languages:python\"></package>",
            )
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/_meta",
                "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/source/science/gsl/_meta",
                gsl_source_meta(),
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let resolved = Cell::new(false);
        let resolver = |_scmsync: &str| -> Result<Option<String>, GeectlError> {
            resolved.set(true);
            Err(GeectlError::new(
                ErrorKind::ConfigError,
                "GEECTL_GITEA_URL: endpoint URL must not contain '?' or '#'".to_string(),
            ))
        };
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_scm_head_resolver(Some(&resolver));
        let err = filing.file(&git_backed_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(err.context.contains("GEECTL_GITEA_URL"), "{}", err.context);
        assert!(resolved.get());
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/devel:languages:python/gsl/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/gsl/_meta".to_string(),
                    true
                ),
                (warnings_search_url("devel:languages:python", "gsl"), true),
                (
                    "https://api.opensuse.org/source/devel:languages:python/_meta".to_string(),
                    true
                ),
                (
                    "https://api.opensuse.org/source/science/gsl/_meta".to_string(),
                    true
                )
            ]
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_missing_obsinfo_refuses() {
        // A git-backed source with no `_scmsync.obsinfo` on the OBS
        // side has not synced yet: refuse, do not file blind. The
        // expected head resolves first, before the missing obsinfo
        // refuses.
        let http =
            with_factory_meta_recording_target(FakeHttp::new(), "devel:languages:python", "gsl")
                .with_get(
                    "https://api.opensuse.org/source/devel:languages:python/gsl/_meta",
                    "<package name=\"gsl\" project=\"devel:languages:python\"></package>",
                )
                .with_get(
                    "https://api.opensuse.org/source/science/gsl/_meta",
                    gsl_source_meta(),
                )
                .with_get_error(
                    "https://api.opensuse.org/source/science/gsl/_scmsync.obsinfo",
                    ErrorKind::NotFound,
                );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let head = freshness_scm_head(GSL_HEAD);
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_scm_head(Some(&head));
        let err = filing.file(&git_backed_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit science/gsl to devel:languages:python/gsl: the OBS side has no _scmsync.obsinfo yet"
            ),
            "{}",
            err.context
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_obsinfo_without_commit_refuses() {
        // An obsinfo body with no `commit:` line names no synced
        // commit: refuse, do not file blind. The expected head
        // resolves first, before the commit-less obsinfo refuses.
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "gsl",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/gsl/_meta",
            "<package name=\"gsl\" project=\"devel:languages:python\"></package>",
        )
        .with_get(
            "https://api.opensuse.org/source/science/gsl/_meta",
            gsl_source_meta(),
        )
        .with_get(
            "https://api.opensuse.org/source/science/gsl/_scmsync.obsinfo",
            "mtime: 1774534342\nurl: https://src.opensuse.org/adamm/gsl.git\nrevision: factory\n",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let head = freshness_scm_head(GSL_HEAD);
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_scm_head(Some(&head));
        let err = filing.file(&git_backed_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "refusing to submit science/gsl to devel:languages:python/gsl: the OBS side _scmsync.obsinfo carries no commit"
            ),
            "{}",
            err.context
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_live_pinned_sha_source_files_without_a_branch_read() {
        // The real value from `network:messaging:xmpp/dino`: the
        // fragment pins a commit while tracking `main`. The pinned
        // SHA is the expected head itself — no branch read, and the
        // filing proceeds when the OBS side carries the pin.
        let pin = "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa";
        // A non-home source opts out of cleanup.
        let payload = SrPayload::new(
            "network:messaging:xmpp",
            "dino",
            "devel:languages:python",
            "dino",
            "Update dino to 2.0",
            "- Update to version 2.0.\n",
            &[],
        )
        .unwrap()
        .without_cleanup();
        // The open-request search URL comes from the client, like
        // the other filing tests.
        let search_url = {
            let probe = FakeHttp::new();
            let probe_obs = ObsClient::with_credentials(&probe, basic_credentials()).unwrap();
            probe_obs
                .search_url_for_target(
                    "network:messaging:xmpp",
                    "dino",
                    "devel:languages:python",
                    "dino",
                )
                .unwrap()
        };
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "network:messaging:xmpp",
            "dino",
            "2.0",
            "devel:languages:python",
            "dino",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/dino/_meta",
            "<package name=\"dino\" project=\"devel:languages:python\"></package>",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
                "https://api.opensuse.org/source/network:messaging:xmpp/dino/_meta",
                &format!(
                    "<package name=\"dino\" project=\"network:messaging:xmpp\"><scmsync>https://src.opensuse.org/xmpp/dino?trackingbranch=main#{pin}</scmsync></package>"
                ),
            )
            .with_get(
                "https://api.opensuse.org/source/network:messaging:xmpp/dino/_scmsync.obsinfo",
                &format!("mtime: 1774534342\ncommit: {pin}\nurl: https://src.opensuse.org/xmpp/dino\nrevision: main\n"),
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let head = freshness_scm_head(pin);
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_scm_head(Some(&head));
        assert_eq!(
            filing.file(&payload).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::Checked,
            })
        );
        // Target package meta, target project meta, source meta,
        // obsinfo, version-guard spec reads, open-request search —
        // no branch read: the pin is the expected head.
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 10);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_supersedes_open_own_sr() {
        // Hop-scoped supersede: an open SR from the same user for
        // the same hop already exists, so filing files the new
        // request and supersedes the open one with it — no refusal,
        // no POST skipped. The search that found it carried source
        // and target in one action.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec!["1398492".to_string()],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // The guard read the target project meta first, then the
        // open-request search ran, then the filing POST, then the
        // supersede POST — file before supersede, so superseded_by
        // always names a request that exists. The search ran
        // against the hop-scoped URL.
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 7);
        assert_eq!(
            http.get_calls()[0].0,
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta"
        );
        assert_eq!(http.get_calls()[3].0, search_url);
        let posted = http.post_calls();
        assert_eq!(posted.len(), 2);
        assert_eq!(
            posted[0].0,
            "https://api.opensuse.org/request?cmd=create&addrevision=1"
        );
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
        assert_eq!(posted[1].1, "superseded by 1400001");
    }

    #[test]
    fn file_supersedes_only_the_same_hop_open_sr() {
        // The plain filing scopes its supersede to the payload's
        // hop, like the forward: an open SR from the same user for
        // the same hop is superseded, and the search that found it
        // carried source and target in one action — an open request
        // for the same package from another source, and a
        // multi-action request spreading the hop across actions,
        // never appear in it.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
                &search_url,
                "<collection matches=\"3\"><request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"1398493\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:alice\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"1398494\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:other\" package=\"foo\" /></action><action type=\"submit\"><source project=\"home:alice\" package=\"bar\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec!["1398492".to_string()],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // The guard read the target project meta first, then the
        // search ran against the hop-scoped URL, then the filing
        // POST, then the one supersede POST.
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 7);
        assert_eq!(
            http.get_calls()[0].0,
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta"
        );
        assert_eq!(http.get_calls()[3].0, search_url);
        let posted = http.post_calls();
        assert_eq!(posted.len(), 2);
        assert_eq!(
            posted[0].0,
            "https://api.opensuse.org/request?cmd=create&addrevision=1"
        );
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
    }

    #[test]
    fn file_forward_supersedes_only_the_same_hop_open_sr() {
        // The forward filing scopes its supersede to the payload's
        // hop: an open SR from the same user for the same hop is
        // superseded, and the search that found it carried source
        // and target in one action — an open request for the same
        // package from another source, and a multi-action request
        // spreading the hop across actions, never appear in it.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
                &forward_guard_search_url(), "<collection matches=\"0\"></collection>",
            )
            .with_get(
                &search_url,
                "<collection matches=\"3\"><request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"1398493\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:alice\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"1398494\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:other\" package=\"foo\" /></action><action type=\"submit\"><source project=\"home:alice\" package=\"bar\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file_forward(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec!["1398492".to_string()],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // The guard search ran first, then the open-submission
        // warnings search, then the target-meta read, then the
        // supersede search against the hop-scoped URL, then the
        // filing POST, then the one supersede POST.
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 7);
        assert_eq!(http.get_calls()[0].0, forward_guard_search_url());
        assert_eq!(
            http.get_calls()[2].0,
            "https://api.opensuse.org/source/devel:languages:python/_meta"
        );
        assert_eq!(http.get_calls()[3].0, search_url);
        let posted = http.post_calls();
        assert_eq!(posted.len(), 2);
        assert_eq!(
            posted[0].0,
            "https://api.opensuse.org/request?cmd=create&addrevision=1"
        );
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
    }

    #[test]
    fn file_forward_dry_run_scopes_the_supersede_note() {
        // The foreign-forward guard runs on the dry-run path too,
        // before the warnings search: an open foreign forward
        // refuses the plan. The filing then runs the validators,
        // which read the source listing; a missing listing reads
        // as no files, as before.
        let http = FakeHttp::new()
            .with_get(
                &forward_guard_search_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                ErrorKind::NotFound,
            )
            .with_get(
                &warnings_search_url("devel:languages:python", "foo"),
                "<collection matches=\"0\"></collection>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        assert_eq!(filing.file_forward(&payload()).unwrap(), None);
        assert_eq!(
            http.get_calls(),
            vec![
                (forward_guard_search_url(), true),
                (
                    "https://api.opensuse.org/source/home:scarabeus_iv/foo".to_string(),
                    true
                ),
                (warnings_search_url("devel:languages:python", "foo"), true)
            ]
        );
        assert!(http.post_calls().is_empty());
        assert!(
            dry.plan().iter().any(|line| line.contains(
                "would: supersede the open forward from home:scarabeus_iv/foo to devel:languages:python/foo with the new request"
            )),
            "plan: {:?}",
            dry.plan()
        );
    }

    #[test]
    fn file_live_skips_other_users_open_sr() {
        // The supersede set is the filer's own requests only: an
        // open SR from another user targeting the package stays
        // open, and no supersede POST is made for it.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1398492\" creator=\"someone_else\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // Only the filing POST: nothing was superseded.
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(
            http.post_calls()[0].0,
            "https://api.opensuse.org/request?cmd=create&addrevision=1"
        );
    }

    #[test]
    fn file_live_supersede_failure_names_new_id_and_remaining() {
        // Two open own SRs; the first supersede succeeds and the
        // second fails: the error names the new id, the failed id,
        // and the ids still open.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
                &search_url,
                "<collection matches=\"2\"><request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"1398493\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            )
            .with_post(
                "https://api.opensuse.org/request/1398493?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"not_found\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("1400001"), "error names the new id");
        assert!(err.context.contains("1398493"), "error names the failed id");
        assert!(
            !err.context.contains("1398492"),
            "already-superseded id is not still open"
        );
        // All three POSTs were attempted: the filing plus both
        // supersedes, in order.
        assert_eq!(http.post_calls().len(), 3);
    }

    #[test]
    fn file_live_supersede_failure_on_declined_id_does_not_claim_still_open() {
        // The second supersede fails and the re-read shows the
        // failed id declined: declined is not final, so the list
        // still aborts — but the error must not call the remaining
        // ids "still open", since the failed one is declined.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
                &search_url,
                "<collection matches=\"2\"><request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"1398493\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            )
            .with_post(
                "https://api.opensuse.org/request/1398493?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"not_found\" />",
            )
            .with_get(
                "https://api.opensuse.org/request/1398493?withhistory=1",
                "<request id=\"1398493\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"declined\" who=\"alice\" when=\"2026-11-24T00:00:00Z\" /><description>Update foo</description></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let err = filing.file(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("1400001"), "error names the new id");
        assert!(err.context.contains("1398493"), "error names the failed id");
        assert!(
            !err.context.contains("still open"),
            "a declined id is not still open: {}",
            err.context
        );
        assert!(
            err.context.contains("still need superseding"),
            "error names what remains: {}",
            err.context
        );
    }

    #[test]
    fn file_live_transport_failure_is_error() {
        // Live mode, credentials present, the open-request search is
        // empty, but the POST itself fails (no canned response =
        // transport error): filing returns Err, it does not silently
        // report a filed id. The version guard's spec reads are
        // registered so the failure is the POST's, not the guard's.
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert!(filing.file(&payload()).is_err());
    }

    #[test]
    fn file_live_with_bearer_token_fails_closed_before_any_write() {
        // A token carries no username, so the hop-scoped lookup
        // refuses: the Factory record read ran first, then the
        // warnings search and the target-meta read, but no hop
        // search GET and no filing POST.
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Bearer {
                token: "tok3n".to_string(),
            },
        )
        .unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert_eq!(
            http.get_calls(),
            vec![
                (
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta".to_string(),
                    true
                ),
                (warnings_search_url("devel:languages:python", "foo"), true),
                (
                    "https://api.opensuse.org/source/devel:languages:python/_meta".to_string(),
                    true
                ),
            ]
        );
        assert!(http.post_calls().is_empty());
    }

    /// The old request a refile supersedes, as the server renders
    /// it: open, for the same hop as `payload()`.
    const OLD_SAME_HOP_XML: &str = r#"<request creator="scarabeus_iv" id="1397357"><action type="submit"><source project="home:scarabeus_iv" package="foo" /><target project="devel:languages:python" package="foo" /></action><state name="new" who="scarabeus_iv" when="2026-11-29T00:00:00" /></request>"#;

    fn refile_http() -> FakeHttp {
        refile_http_with_versions("2.0", "1.0")
    }

    /// The canned responses for a live refile with the given
    /// filed and target versions: the old request reads as an
    /// open same-hop submit, the hop-scoped open-request search
    /// is empty, filing creates 1400001, superseding 1397357
    /// with it succeeds.
    fn refile_http_with_versions(source_version: &str, target_version: &str) -> FakeHttp {
        let probe_http = FakeHttp::new();
        let obs_probe = ObsClient::with_credentials(&probe_http, basic_credentials()).unwrap();
        let search_url = obs_probe
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        // The post-create sweep re-reads the hop after the create:
        // the canned refile answers it with an empty collection.
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='home:scarabeus_iv'",
                "source/@package='foo'",
                "target/@project='devel:languages:python'",
                "target/@package='foo'",
            ],
        );
        with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            source_version,
            "devel:languages:python",
            "foo",
            target_version,
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
                "https://api.opensuse.org/request/1397357?withhistory=1",
                OLD_SAME_HOP_XML,
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(&sweep_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            )
    }

    #[test]
    fn refile_live_files_then_supersedes_in_order() {
        let http = refile_http();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.refile(&payload(), "1397357").unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec!["1397357".to_string()],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // The Factory record read first, then the target project
        // meta read, then the old-request read, then the version
        // guard read both specs, then the hop-scoped open-request
        // search, then the filing POST,
        // then the supersede POST — file before supersede, so
        // superseded_by always names a request that exists.
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 8);
        assert_eq!(
            http.get_calls()[0].0,
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta"
        );
        assert_eq!(
            http.get_calls()[2].0,
            "https://api.opensuse.org/source/devel:languages:python/_meta"
        );
        assert_eq!(
            http.get_calls()[3].0,
            "https://api.opensuse.org/request/1397357?withhistory=1"
        );
        let posted = http.post_calls();
        assert_eq!(posted.len(), 2);
        assert_eq!(
            posted[0].0,
            "https://api.opensuse.org/request?cmd=create&addrevision=1"
        );
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
        assert_eq!(posted[1].1, "superseded by 1400001");
    }

    #[test]
    fn refile_live_files_when_old_is_the_only_open_sr() {
        // The old request is open for the same package, so it is in
        // the open list and the refile supersedes it along with any
        // others — a refile over an open request files first, then
        // supersedes.
        let probe_http = FakeHttp::new();
        let obs_probe = ObsClient::with_credentials(&probe_http, basic_credentials()).unwrap();
        let search_url = obs_probe
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
                "https://api.opensuse.org/request/1397357?withhistory=1",
                OLD_SAME_HOP_XML,
            )
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1397357\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.refile(&payload(), "1397357").unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec!["1397357".to_string()],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert_eq!(http.post_calls().len(), 2);
    }

    #[test]
    fn refile_live_supersedes_all_same_hop_open_srs() {
        // Same-hop supersede: a second open request for the hop no
        // longer blocks the filing — the refile files the new
        // request and supersedes the named old one plus the other
        // open one for the hop, the named one first.
        let probe_http = FakeHttp::new();
        let obs_probe = ObsClient::with_credentials(&probe_http, basic_credentials()).unwrap();
        let search_url = obs_probe
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
                "https://api.opensuse.org/request/1397357?withhistory=1",
                OLD_SAME_HOP_XML,
            )
            .with_get(
                &search_url,
                "<collection matches=\"2\"><request id=\"1397357\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            )
            .with_post(
                "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.refile(&payload(), "1397357").unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec!["1397357".to_string(), "1398492".to_string()],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // Filing POST first, then both supersedes in order — file
        // before supersede, so superseded_by always names a request
        // that exists.
        let posted = http.post_calls();
        assert_eq!(posted.len(), 3);
        assert_eq!(
            posted[0].0,
            "https://api.opensuse.org/request?cmd=create&addrevision=1"
        );
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
        assert_eq!(
            posted[2].0,
            "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
    }

    #[test]
    fn refile_live_leaves_other_hop_open_sr_alone() {
        // Hop-scoped supersede: the open search returns a second
        // open request for the same package aimed at another hop —
        // the 1401488 shape, hardware to Factory — and the refile
        // supersedes only the same-hop one. The parser drops the
        // other-hop request even when the search returns it.
        let probe_http = FakeHttp::new();
        let obs_probe = ObsClient::with_credentials(&probe_http, basic_credentials()).unwrap();
        let search_url = obs_probe
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
                "https://api.opensuse.org/request/1397357?withhistory=1",
                OLD_SAME_HOP_XML,
            )
            .with_get(
                &search_url,
                "<collection matches=\"2\"><request id=\"1397357\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"1401488\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"hardware\" package=\"foo\" /><target project=\"openSUSE:Factory\" package=\"foo\" /></action><state name=\"review\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.refile(&payload(), "1397357").unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec!["1397357".to_string()],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // Only the same-hop supersede was posted: the other-hop
        // request stays open.
        let posted = http.post_calls();
        assert_eq!(posted.len(), 2);
        assert_eq!(
            posted[0].0,
            "https://api.opensuse.org/request?cmd=create&addrevision=1"
        );
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
    }

    /// The 1401488 shape: open, but aimed at another target —
    /// hardware to Factory — so a refile over it must refuse: the
    /// target differs.
    const OLD_OTHER_HOP_XML: &str = r#"<request creator="scarabeus_iv" id="1401488"><action type="submit"><source project="hardware" package="foo" /><target project="openSUSE:Factory" package="foo" /></action><state name="review" who="scarabeus_iv" when="2026-11-29T00:00:00" /></request>"#;

    #[test]
    fn refile_refuses_old_id_for_another_hop() {
        // The live instance: filing home to hardware named the
        // hardware-to-Factory request as the old one, and the
        // package-wide supersede killed it. A refile over a
        // request aimed at another target is refused before
        // anything is filed — no filing POST, no search, no
        // supersede.
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
                "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
            )
            .with_get(
                "https://api.opensuse.org/request/1401488?withhistory=1",
                OLD_OTHER_HOP_XML,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.refile(&payload(), "1401488").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("1401488"), "error names the old id");
        assert!(
            err.context.contains("hardware") && err.context.contains("openSUSE:Factory"),
            "error names the old request's hop: {}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 4);
        assert!(http.post_calls().is_empty());
    }

    /// The live refile shape: open, for the same target as
    /// `payload()`, but from another source — a re-branched source —
    /// so a refile over it must succeed.
    const OLD_OTHER_SOURCE_SAME_TARGET_XML: &str = r#"<request creator="scarabeus_iv" id="1397357"><action type="submit"><source project="home:scarabeus_iv:branches:home:scarabeus_iv:foo" package="foo" /><target project="devel:languages:python" package="foo" /></action><state name="new" who="scarabeus_iv" when="2026-11-29T00:00:00" /></request>"#;

    #[test]
    fn refile_live_allows_old_id_from_another_source_same_target() {
        // The re-branch workflow: the first request was filed from
        // one branch, the refile comes from a re-branched source for
        // the same target. The named old request names the target,
        // so the refile files the new request and supersedes it —
        // the source may differ.
        let probe_http = FakeHttp::new();
        let obs_probe = ObsClient::with_credentials(&probe_http, basic_credentials()).unwrap();
        let search_url = obs_probe
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
                "https://api.opensuse.org/request/1397357?withhistory=1",
                OLD_OTHER_SOURCE_SAME_TARGET_XML,
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.refile(&payload(), "1397357").unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec!["1397357".to_string()],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        let posted = http.post_calls();
        assert_eq!(posted.len(), 2);
        assert_eq!(
            posted[0].0,
            "https://api.opensuse.org/request?cmd=create&addrevision=1"
        );
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
    }

    #[test]
    fn refile_refuses_closed_old_id() {
        // The named old request is for the target but already
        // accepted: superseding it would fail after filing, so
        // the refile refuses before anything is filed.
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
        )
        .with_get(
            "https://api.opensuse.org/request/1397357?withhistory=1",
            r#"<request creator="scarabeus_iv" id="1397357"><action type="submit"><source project="home:scarabeus_iv" package="foo" /><target project="devel:languages:python" package="foo" /></action><state name="accepted" who="scarabeus_iv" when="2026-11-29T00:00:00" /></request>"#,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.refile(&payload(), "1397357").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("1397357"), "error names the old id");
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn refile_refuses_old_id_without_submit_action() {
        // The named old request is open but carries no submit
        // action — a delete request for the package — so it names
        // no hop and the refile refuses before filing.
        let http = with_factory_meta_recording_target(
            FakeHttp::new(),
            "devel:languages:python",
            "foo",
        )
        .with_get(
            "https://api.opensuse.org/request/1397357?withhistory=1",
            r#"<request creator="scarabeus_iv" id="1397357"><action type="delete"><target project="devel:languages:python" package="foo" /></action><state name="new" who="scarabeus_iv" when="2026-11-29T00:00:00" /></request>"#,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.refile(&payload(), "1397357").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("no submit action"),
            "error names the missing action: {}",
            err.context
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn refile_refuses_missing_old_id() {
        // The named old request does not exist: the read fails
        // with NotFound before anything is filed — no filing
        // POST, no supersede.
        let http =
            with_factory_meta_recording_target(FakeHttp::new(), "devel:languages:python", "foo")
                .with_get_error(
                    "https://api.opensuse.org/request/1397357?withhistory=1",
                    ErrorKind::NotFound,
                );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.refile(&payload(), "1397357").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn refile_dry_run_returns_none_and_records_both_steps() {
        let http =
            with_factory_meta_recording_target(FakeHttp::new(), "devel:languages:python", "foo");
        let http = http.with_get_error(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo",
            ErrorKind::NotFound,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = payload();
        assert_eq!(filing.refile(&payload, "1397357").unwrap(), None);
        assert_eq!(http.get_calls().len(), 3);
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] open-pull-request warnings unavailable: no Gitea client wired in".to_string(),
                "[dry-run] would: file submit request for foo to devel:languages:python (unverified: dry-run does not check the scmsync target, source freshness, or open requests)"
                    .to_string(),
                "[dry-run] --- would-be submit request (dry-run) ---".to_string(),
                "[dry-run] source: home:scarabeus_iv/foo".to_string(),
                "[dry-run] target: devel:languages:python/foo".to_string(),
                "[dry-run] description: Update foo to 2.0".to_string(),
                format!("[dry-run] changes entry: {}", payload.changes_entry()),
                format!("[dry-run] {}", payload.to_xml()),
                "[dry-run] --- end of would-be submit request ---".to_string(),
                "[dry-run] target devel verification skipped: home:scarabeus_iv/foo is a home/branch project, not a devel project".to_string(),
                "[dry-run] verified devel:languages:python/foo is the recorded devel project and package of openSUSE:Factory/foo".to_string(),
                "[dry-run] would: supersede submit request 1397357 with the new request (unverified: dry-run does not check the old request is open for this target)"
                    .to_string(),
                "[dry-run] would: supersede all other open submit requests from home:scarabeus_iv/foo to devel:languages:python/foo with the new request"
                    .to_string(),
                    "[dry-run] skipped: source-vs-base validators: no package home:scarabeus_iv/foo".to_string(),
            ]
        );
    }

    #[test]
    fn refile_supersede_failure_names_the_new_id() {
        // Filing succeeds but the supersede does not: the error must
        // carry the new id so the caller can finish manually — the
        // old request is still open and the new one unlinked.
        let probe_http = FakeHttp::new();
        let obs_probe = ObsClient::with_credentials(&probe_http, basic_credentials()).unwrap();
        let search_url = obs_probe
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
                "https://api.opensuse.org/request/1397357?withhistory=1",
                OLD_SAME_HOP_XML,
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"not_found\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.refile(&payload(), "1397357").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.context.contains("1400001"), "error names the new id");
        assert!(err.context.contains("1397357"), "error names the old id");
    }

    #[test]
    fn refile_rejects_invalid_old_id_without_http() {
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert!(filing.refile(&payload(), "not-an-id").is_err());
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    /// The search URL for an action-type dedup check, built from the
    /// same match expression the client builds: state plus the
    /// action's source/target parts, in production order.
    fn action_match_url(action_type: &str, parts: &[&str]) -> String {
        let match_expr = format!(
            "(state/@name='new' or state/@name='review') and action/@type='{action_type}' and action[{}]",
            parts.join(" and ")
        );
        build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", &match_expr)],
        )
    }

    fn change_devel_payload() -> ChangeDevelPayload {
        ChangeDevelPayload::new(
            "devel:languages:python",
            "foo",
            "openSUSE:Factory",
            "foo",
            "Move foo to Factory",
        )
        .expect("test change devel payload")
    }

    /// The dedup search URL for an add-role filing on
    /// `openSUSE:Factory/foo`, written out in full: the test pins
    /// the exact URL the client sends, not a rebuild of it.
    const ADD_ROLE_SEARCH_URL: &str = "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27add_role%27%20and%20action%5Btarget%2F%40project%3D%27openSUSE%3AFactory%27%20and%20target%2F%40package%3D%27foo%27%5D";
    /// The dedup search URL for a project-level add-role filing on
    /// `openSUSE:Factory`, written out in full, like
    /// [`ADD_ROLE_SEARCH_URL`].
    const ADD_ROLE_PROJECT_SEARCH_URL: &str = "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27add_role%27%20and%20action%5Btarget%2F%40project%3D%27openSUSE%3AFactory%27%5D";

    fn add_role_payload() -> AddRolePayload {
        AddRolePayload::new(
            "openSUSE:Factory",
            Some("foo"),
            Some(("alice", "maintainer")),
            None,
            "Grant alice the maintainer role on foo",
        )
        .expect("test add role payload")
    }

    #[test]
    fn add_role_payload_refuses_person_and_group_with_different_roles() {
        let err = AddRolePayload::new(
            "openSUSE:Factory",
            Some("foo"),
            Some(("alice", "maintainer")),
            Some(("factory-maintainers", "reviewer")),
            "Grant roles",
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(AddRolePayload::new(
            "openSUSE:Factory",
            Some("foo"),
            Some(("alice", "maintainer")),
            Some(("factory-maintainers", "maintainer")),
            "Grant roles",
        )
        .is_ok());
    }

    fn delete_package_payload() -> DeletePayload {
        DeletePayload::new(
            "openSUSE:Factory",
            DeleteTarget::Package("foo".to_string()),
            "Drop foo",
        )
        .expect("test delete payload")
    }

    fn delete_repository_payload() -> DeletePayload {
        DeletePayload::new(
            "openSUSE:Factory",
            DeleteTarget::Repository("standard".to_string()),
            "Drop the standard repository",
        )
        .expect("test delete payload")
    }

    fn delete_project_payload() -> DeletePayload {
        DeletePayload::new(
            "openSUSE:Factory",
            DeleteTarget::WholeProject,
            "Drop Factory",
        )
        .expect("test delete payload")
    }

    fn incident_payload_with_release_project() -> MaintenanceIncidentPayload {
        incident_payload()
            .with_release_project("openSUSE:Leap:15.6:Update")
            .expect("test incident release project")
    }

    #[test]
    fn file_maintenance_incident_dry_run_checks_for_an_open_incident() {
        // The pre-create check runs on the dry-run path too: the
        // search runs first, and the plan carries no "unverified"
        // qualifier once it found nothing open.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new().with_get(&search_url, "<collection matches=\"0\"></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = incident_payload();
        assert_eq!(filing.file_maintenance_incident(&payload).unwrap(), None);
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: file maintenance incident request for home:alice:branches:OBS_Maintained:foo/foo to openSUSE:Maintenance"
                    .to_string(),
                "[dry-run] --- would-be maintenance incident request (dry-run) ---".to_string(),
                "[dry-run] source: home:alice:branches:OBS_Maintained:foo/foo".to_string(),
                "[dry-run] target: openSUSE:Maintenance".to_string(),
                "[dry-run] description: Maintenance incident for foo".to_string(),
                format!("[dry-run] {}", payload.to_xml()),
                "[dry-run] --- end of would-be maintenance incident request ---".to_string(),
                "[dry-run] would: supersede any open maintenance incident request for home:alice:branches:OBS_Maintained:foo/foo to openSUSE:Maintenance with the new request"
                    .to_string(),
            ]
        );
    }

    #[test]
    fn file_maintenance_incident_live_files_with_add_revision() {
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new()
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = incident_payload();
        assert_eq!(
            filing.file_maintenance_incident(&payload).unwrap(),
            Some(FiledMaintenanceIncident {
                id: "1400001".to_string(),
                superseded: vec![],
            })
        );
        // The dedup search ran first, then the filing POST — with
        // addrevision=1, which pins source_rev to the filed source.
        assert_eq!(http.get_calls().len(), 2);
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        assert_eq!(
            posted[0].0,
            "https://api.opensuse.org/request?cmd=create&addrevision=1"
        );
        assert_eq!(posted[0].1, payload.to_xml());
    }

    #[test]
    fn file_maintenance_incident_permission_denied_names_update_fallback() {
        // A permission denial on the incident filing names the
        // `:Update` fallback: branch the package from the `:Update`
        // project instead.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new()
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post_error(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                ErrorKind::AuthFailed,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_maintenance_incident(&incident_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            err.to_string()
                .contains("branch the package from the :Update project instead"),
            "error names the :Update fallback: {err}",
        );
    }

    #[test]
    fn file_live_sweeps_a_concurrent_filing() {
        // The race the submit post-create sweep closes: the
        // pre-create check saw nothing, but a concurrent filing for
        // the same hop landed before the create POST. The sweep
        // re-reads the open submit requests after the create and
        // supersedes the concurrent one, so exactly one submit stays
        // open — and the new filing is never superseded with itself.
        let probe_http = FakeHttp::new();
        let obs_probe = ObsClient::with_credentials(&probe_http, basic_credentials()).unwrap();
        let search_url = obs_probe
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='home:scarabeus_iv'",
                "source/@package='foo'",
                "target/@project='devel:languages:python'",
                "target/@package='foo'",
            ],
        );
        let concurrent = "<collection matches=\"2\"><request id=\"1400001\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>";
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(&sweep_url, concurrent)
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        )
        .with_post(
            "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec!["1398492".to_string()],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // The guard reads, the pre-create search, the validator
        // check's source and target listing reads, the filing
        // POST, the sweep search, then the supersede POST — file
        // before supersede, so superseded_by always names a request
        // that exists.
        // Plus the validator check's source and target
        // listing reads, on top of the filing's own reads.
        assert_eq!(http.get_calls().len(), 7);
        assert_eq!(http.get_calls()[6].0, sweep_url);
        let posted = http.post_calls();
        assert_eq!(posted.len(), 2);
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
    }

    #[test]
    fn file_live_sweep_leaves_a_newer_concurrent_filing() {
        // The sweep supersedes only older submit requests: a
        // concurrent filing with a higher id is converging on its
        // own request, and superseding it here while that filing
        // supersedes this one would leave zero open requests
        // instead of one.
        let probe_http = FakeHttp::new();
        let obs_probe = ObsClient::with_credentials(&probe_http, basic_credentials()).unwrap();
        let search_url = obs_probe
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='home:scarabeus_iv'",
                "source/@package='foo'",
                "target/@project='devel:languages:python'",
                "target/@package='foo'",
            ],
        );
        let concurrent = "<collection matches=\"2\"><request id=\"1400001\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"1400002\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>";
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(&sweep_url, concurrent)
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        // The create ran; no supersede ran.
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_sweep_reports_a_foreign_concurrent_filing() {
        // A concurrent filing from another user landed between the
        // check and the create: the sweep cannot supersede it, so
        // the filing reports the duplicate instead of leaving two
        // open submit requests standing silently.
        let probe_http = FakeHttp::new();
        let obs_probe = ObsClient::with_credentials(&probe_http, basic_credentials()).unwrap();
        let search_url = obs_probe
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='home:scarabeus_iv'",
                "source/@package='foo'",
                "target/@project='devel:languages:python'",
                "target/@package='foo'",
            ],
        );
        let concurrent = "<collection matches=\"2\"><request id=\"1400001\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"1399002\" creator=\"alice\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>";
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(&sweep_url, concurrent)
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::FiledForeignDuplicate);
        assert!(
            err.context.contains(
                "filed submit request 1400001: duplicates foreign open submit request(s) 1399002 for the same hop; the duplicate stands"
            ),
            "error names the filed request and the foreign duplicate: {err}"
        );
        // The create ran; no supersede ran.
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_forward_live_sweep_reports_a_foreign_concurrent_filing() {
        // The Forward row's foreign arm is Refuse, so a foreign
        // forward that lands between the pre-create check and the
        // create is a race the check missed: the filing stands, and
        // the error names the filed request first and says the
        // duplicate landed after the check — it is not InvalidInput,
        // so a retrying caller does not file again.
        let probe_http = FakeHttp::new();
        let obs_probe = ObsClient::with_credentials(&probe_http, basic_credentials()).unwrap();
        let search_url = obs_probe
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='home:scarabeus_iv'",
                "source/@package='foo'",
                "target/@project='devel:languages:python'",
                "target/@package='foo'",
            ],
        );
        let concurrent = "<collection matches=\"2\"><request id=\"1400001\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request><request id=\"1399002\" creator=\"alice\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>";
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
            &forward_guard_search_url(),
            "<collection matches=\"0\"></collection>",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_get(&sweep_url, concurrent)
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file_forward(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::FiledForeignDuplicate);
        assert!(
            err.context.contains(
                "filed submit request 1400001: foreign open submit request(s) 1399002 for the same hop landed after the pre-create check; the duplicate stands"
            ),
            "error names the filed request and the race: {err}"
        );
        // The create ran; no supersede ran.
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_live_sweep_read_failure_still_supersedes_the_queued_sr() {
        // The sweep's re-read fails after the create: the submit
        // request the pre-create check queued is still superseded,
        // and the error names the new request and says a re-run
        // converges via the pre-create check.
        let probe_http = FakeHttp::new();
        let obs_probe = ObsClient::with_credentials(&probe_http, basic_credentials()).unwrap();
        let search_url = obs_probe
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let sweep_url = action_match_url(
            "submit",
            &[
                "source/@project='home:scarabeus_iv'",
                "source/@package='foo'",
                "target/@project='devel:languages:python'",
                "target/@package='foo'",
            ],
        );
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
            "https://api.opensuse.org/source/devel:languages:python/_meta",
            "<project name=\"devel:languages:python\"><title>Devel languages python</title></project>",
        )
        .with_get(
            &search_url,
            "<collection matches=\"1\"><request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
        )
        .with_get_error(&sweep_url, ErrorKind::NetworkError)
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        )
        .with_post(
            "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001",
            "<status code=\"ok\" />",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert!(
            err.context.contains("1400001"),
            "error names the new request: {err}"
        );
        assert!(
            err.context.contains("1398492"),
            "error names the request superseded despite the failed read: {err}"
        );
        assert!(
            err.context.contains("re-run"),
            "error says a re-run converges: {err}"
        );
        // The create ran and the queued supersede ran.
        assert_eq!(http.post_calls().len(), 2);
    }

    #[test]
    fn file_maintenance_incident_live_sweeps_a_concurrent_filing() {
        // The race the post-create sweep closes: the pre-create
        // check saw nothing, but a concurrent filing for the same
        // identity landed before the create POST. The sweep
        // re-reads the open incidents after the create and
        // supersedes the concurrent one, so exactly one incident
        // stays open — and the new filing is never superseded with
        // itself.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let concurrent = "<collection matches=\"2\"><request id=\"1400001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request><request id=\"1399002\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>";
        let http = FakeHttp::new()
            .with_get_sequence(
                &search_url,
                &["<collection matches=\"0\"></collection>", concurrent],
            )
            .with_get(&search_url, concurrent)
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1399002?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing
                .file_maintenance_incident(&incident_payload())
                .unwrap(),
            Some(FiledMaintenanceIncident {
                id: "1400001".to_string(),
                superseded: vec!["1399002".to_string()],
            })
        );
        // The pre-create search and the sweep search: two reads
        // of the same search URL — the sweep classifies ownership
        // from the one with-creators read, not a second lookup.
        assert_eq!(http.get_calls().len(), 2);
        let posted = http.post_calls();
        assert_eq!(posted.len(), 2);
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request/1399002?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
    }

    #[test]
    fn file_maintenance_incident_live_sweep_leaves_a_newer_concurrent_filing() {
        // The sweep supersedes only older incidents: a concurrent
        // filing with a higher id is converging on its own incident,
        // and superseding it here while that filing supersedes this
        // one would leave zero open incidents instead of one.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let concurrent = "<collection matches=\"2\"><request id=\"1400001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request><request id=\"1400002\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>";
        let http = FakeHttp::new()
            .with_get_sequence(
                &search_url,
                &["<collection matches=\"0\"></collection>", concurrent],
            )
            .with_get(&search_url, concurrent)
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing
                .file_maintenance_incident(&incident_payload())
                .unwrap(),
            Some(FiledMaintenanceIncident {
                id: "1400001".to_string(),
                superseded: vec![],
            })
        );
        // The create ran; no supersede ran.
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_maintenance_incident_live_sweep_reports_a_foreign_concurrent_filing() {
        // A concurrent filing from another user landed between the
        // check and the create: the sweep cannot supersede it, so
        // the filing reports the duplicate instead of leaving two
        // open incidents standing silently.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let concurrent = "<collection matches=\"2\"><request id=\"1400001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request><request id=\"1399003\" creator=\"bob\"><action type=\"maintenance_incident\"><source project=\"home:bob:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>";
        let http = FakeHttp::new()
            .with_get_sequence(
                &search_url,
                &["<collection matches=\"0\"></collection>", concurrent],
            )
            .with_get(&search_url, concurrent)
            .with_get(
                "https://api.opensuse.org/request/1399003?withhistory=1",
                "<request id=\"1399003\" creator=\"bob\"><action type=\"maintenance_incident\"><source project=\"home:bob:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" who=\"bob\" when=\"2026-12-04T00:00:00Z\" /></request>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_maintenance_incident(&incident_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::FiledForeignDuplicate);
        assert!(
            err.to_string().contains("1400001"),
            "the error must name the filed request: {err}",
        );
        assert!(
            err.to_string().contains("1399003"),
            "the error must name the foreign open incident: {err}",
        );
        // The create ran; no supersede ran (nothing own to supersede).
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_maintenance_incident_live_sweep_with_token_credentials_classifies_by_the_filer() {
        // Token credentials carry no username, so the sweep cannot
        // check ownership against the login: it classifies against
        // the filer the create response named instead — the
        // concurrent filing from the same filer is superseded, and
        // a foreign one is reported, never queued.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let concurrent = "<collection matches=\"2\"><request id=\"1400001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request><request id=\"1399002\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>";
        let http = FakeHttp::new()
            .with_get_sequence(
                &search_url,
                &["<collection matches=\"0\"></collection>", concurrent],
            )
            .with_get(&search_url, concurrent)
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1399002?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Bearer {
                token: "abc".to_string(),
            },
        )
        .unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing
                .file_maintenance_incident(&incident_payload())
                .unwrap(),
            Some(FiledMaintenanceIncident {
                id: "1400001".to_string(),
                superseded: vec!["1399002".to_string()],
            })
        );
        // The pre-create search and the sweep search: two reads
        // of the same search URL — the sweep classifies against the
        // filer from the one with-creators read.
        assert_eq!(http.get_calls().len(), 2);
    }

    /// A `show_request` document for a maintenance incident in the
    /// given state: what the sweep's re-reads assert on.
    fn incident_request_doc(id: &str, creator: &str, state: &str) -> String {
        format!(
            "<request id=\"{id}\" creator=\"{creator}\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"{state}\" who=\"{creator}\" when=\"2026-12-04T00:00:00Z\" /></request>"
        )
    }

    #[test]
    fn file_maintenance_incident_live_sweep_skips_an_already_superseded_target_and_supersedes_the_rest(
    ) {
        // Three concurrent filings: this filing's sweep queues two
        // older own incidents, but another filing superseded the
        // first before this sweep ran. The supersede fails on the
        // server — a transition out of a final state is refused —
        // and the sweep re-reads the target, sees it closed, skips
        // it, and supersedes the rest instead of aborting the list.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let concurrent = "<collection matches=\"3\"><request id=\"1400001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request><request id=\"1399001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request><request id=\"1399002\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>";
        let http = FakeHttp::new()
            .with_get_sequence(
                &search_url,
                &["<collection matches=\"0\"></collection>", concurrent],
            )
            .with_get(&search_url, concurrent)
            .with_get(
                "https://api.opensuse.org/request/1399001?withhistory=1",
                &incident_request_doc("1399001", "scarabeus_iv", "superseded"),
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post_error(
                "https://api.opensuse.org/request/1399001?cmd=changestate&newstate=superseded&superseded_by=1400001",
                ErrorKind::AuthFailed,
            )
            .with_post(
                "https://api.opensuse.org/request/1399002?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing
                .file_maintenance_incident(&incident_payload())
                .unwrap(),
            Some(FiledMaintenanceIncident {
                id: "1400001".to_string(),
                superseded: vec!["1399002".to_string()],
            })
        );
        // The create ran, the supersede of the already-closed
        // incident failed, and the supersede of the rest still ran.
        let posted = http.post_calls();
        assert_eq!(posted.len(), 3);
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request/1399001?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
        assert_eq!(
            posted[2].0,
            "https://api.opensuse.org/request/1399002?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
        // The pre-create search, the sweep search, and the
        // re-read of the closed target.
        assert_eq!(http.get_calls().len(), 3);
    }

    #[test]
    fn file_maintenance_incident_live_sweep_supersede_failure_on_a_still_open_target_aborts() {
        // The re-read decides, not the error: a supersede failure
        // whose target still reads open aborts the list as before,
        // and the ids behind it are never attempted.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let concurrent = "<collection matches=\"3\"><request id=\"1400001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request><request id=\"1399001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request><request id=\"1399002\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>";
        let http = FakeHttp::new()
            .with_get_sequence(
                &search_url,
                &["<collection matches=\"0\"></collection>", concurrent],
            )
            .with_get(&search_url, concurrent)
            .with_get(
                "https://api.opensuse.org/request/1399001?withhistory=1",
                &incident_request_doc("1399001", "scarabeus_iv", "new"),
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post_error(
                "https://api.opensuse.org/request/1399001?cmd=changestate&newstate=superseded&superseded_by=1400001",
                ErrorKind::AuthFailed,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_maintenance_incident(&incident_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(
            err.context.contains("1400001"),
            "error names the new id: {err}"
        );
        assert!(
            err.context.contains("1399001"),
            "error names the failed id: {err}"
        );
        assert!(
            err.context.contains("1399002"),
            "error names the id still open behind it: {err}"
        );
        // The create ran and the failed supersede ran; the supersede
        // behind it never ran.
        assert_eq!(http.post_calls().len(), 2);
    }

    #[test]
    fn file_maintenance_incident_live_sweep_read_failure_still_supersedes_the_queued_incident() {
        // The sweep's open-incident read for the second package
        // fails after the create: the incident the pre-create check
        // queued is still superseded, and the error names the new
        // incident and says a re-run converges via the pre-create
        // check.
        let foo_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let bar_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='bar'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let foo_open = "<collection matches=\"1\"><request id=\"1399001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>";
        let http = FakeHttp::new()
            .with_get_sequence(&foo_url, &[foo_open, foo_open])
            .with_get_sequence(&bar_url, &["<collection matches=\"0\"></collection>"])
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1399001?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = MaintenanceIncidentPayload::new(
            "home:alice:branches:OBS_Maintained:foo",
            &["foo", "bar"],
            "openSUSE:Maintenance",
            "Maintenance incident for foo and bar",
        )
        .expect("test incident payload");
        let err = filing.file_maintenance_incident(&payload).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert!(
            err.context.contains("1400001"),
            "error names the new incident: {err}"
        );
        assert!(
            err.context.contains("1399001"),
            "error names the incident superseded despite the failed read: {err}"
        );
        assert!(
            err.context.contains("re-run"),
            "error says a re-run converges: {err}"
        );
        // The create ran and the queued supersede ran.
        assert_eq!(http.post_calls().len(), 2);
    }

    #[test]
    fn file_maintenance_incident_live_sweep_read_failure_with_token_credentials_names_the_search() {
        // The sweep's open-incident read fails after the create
        // under token credentials: the older incident's id is
        // unknown because the read failed, so the error names the
        // search that lists the open incidents for this source
        // instead of naming an id.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new()
            .with_get_sequence(&search_url, &["<collection matches=\"0\"></collection>"])
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Bearer {
                token: "abc".to_string(),
            },
        )
        .unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_maintenance_incident(&incident_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert!(
            err.context.contains("1400001"),
            "error names the new incident: {err}"
        );
        assert!(
            err.context.contains("its id is unknown"),
            "error says the older incident's id is unknown: {err}"
        );
        assert!(
            err.context.contains(
                "geectl request search --type maintenance_incident --state new --state review --target-project openSUSE:Maintenance --source-package foo"
            ),
            "error names the search that lists the open incidents: {err}"
        );
        // Only the create ran: nothing was queued to supersede.
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_maintenance_incident_live_sweep_with_token_credentials_reports_a_foreign_concurrent_filing(
    ) {
        // Token credentials carry no username, so the sweep
        // classifies against the filer the create response named:
        // the filer's own concurrent filing is superseded and the
        // foreign one is reported — never queued for a supersede
        // the server refuses — with the token named as unable to
        // supersede it.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let concurrent = "<collection matches=\"3\"><request id=\"1400001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request><request id=\"1399002\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request><request id=\"1399003\" creator=\"bob\"><action type=\"maintenance_incident\"><source project=\"home:bob:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>";
        let http = FakeHttp::new()
            .with_get_sequence(
                &search_url,
                &["<collection matches=\"0\"></collection>", concurrent],
            )
            .with_get(&search_url, concurrent)
            .with_get(
                "https://api.opensuse.org/request/1399003?withhistory=1",
                &incident_request_doc("1399003", "bob", "new"),
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1399002?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Bearer {
                token: "test-token".to_string(),
            },
        )
        .unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_maintenance_incident(&incident_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::FiledForeignDuplicate);
        assert!(
            err.context.contains("1400001"),
            "error names the filed request: {err}"
        );
        assert!(
            err.context.contains("1399003"),
            "error names the foreign open incident: {err}"
        );
        assert!(
            err.context
                .contains("this token cannot supersede a foreign request"),
            "error says the token cannot supersede it: {err}"
        );
        // The create ran and the filer's own incident was
        // superseded; the foreign incident was never queued.
        let posted = http.post_calls();
        assert_eq!(posted.len(), 2);
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request/1399002?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
    }

    #[test]
    fn file_maintenance_incident_live_sweep_does_not_report_a_foreign_incident_that_closed() {
        // A foreign incident that closed between the sweep's read
        // and the report is classified foreign from the one read,
        // but the re-verification at report time reads it closed, so
        // the filing succeeds instead of reporting a duplicate that
        // no longer stands.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let concurrent = "<collection matches=\"2\"><request id=\"1400001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request><request id=\"1399003\" creator=\"bob\"><action type=\"maintenance_incident\"><source project=\"home:bob:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>";
        let http = FakeHttp::new()
            .with_get_sequence(
                &search_url,
                &["<collection matches=\"0\"></collection>", concurrent],
            )
            .with_get(&search_url, concurrent)
            .with_get(
                "https://api.opensuse.org/request/1399003?withhistory=1",
                &incident_request_doc("1399003", "bob", "superseded"),
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing
                .file_maintenance_incident(&incident_payload())
                .unwrap(),
            Some(FiledMaintenanceIncident {
                id: "1400001".to_string(),
                superseded: vec![],
            })
        );
        // The create ran; no supersede ran (nothing own to supersede).
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_maintenance_incident_live_refuses_when_open_incident_exists() {
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new().with_get(
            &search_url,
            "<collection matches=\"1\"><request id=\"1399001\" creator=\"alice\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_maintenance_incident(&incident_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_maintenance_incident_live_refuses_when_open_incident_exists_with_token_credentials() {
        // Token credentials carry no username, so ownership of the
        // open incident cannot be checked: any open incident refuses
        // the filing, before any ownership lookup or filing POST.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new().with_get(
            &search_url,
            "<collection matches=\"1\"><request id=\"1399001\" creator=\"alice\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>",
        );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Bearer {
                token: "tok3n".to_string(),
            },
        )
        .unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_maintenance_incident(&incident_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        // The open-incident search ran; the ownership lookup and
        // the filing never did.
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_maintenance_incident_live_refuses_when_open_incident_from_other_branch_exists() {
        // The server's incident identity has no source project, so an
        // equivalent incident filed from another branch blocks too.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new().with_get(
            &search_url,
            "<collection matches=\"1\"><request id=\"1399001\" creator=\"bob\"><action type=\"maintenance_incident\"><source project=\"home:bob:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_maintenance_incident(&incident_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_maintenance_incident_live_files_when_open_incident_has_other_release_project() {
        // The open incident releases elsewhere: the server's incident
        // identity includes the release project, so this is a
        // different incident, not a duplicate.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new()
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1399001\" creator=\"alice\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing
                .file_maintenance_incident(&incident_payload_with_release_project())
                .unwrap(),
            Some(FiledMaintenanceIncident {
                id: "1400001".to_string(),
                superseded: vec![],
            })
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_maintenance_incident_live_does_not_supersede_an_open_incident_with_a_stored_release_project(
    ) {
        // The open incident carries a stored release project and the
        // filing names none: the server resolves the filing-time value
        // from the link, so the stored value may name another release
        // project — a different incident, not a duplicate to supersede.
        // The filing files fresh and leaves the open incident open,
        // even when it is the filer's own.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new()
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1399001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" releaseproject=\"openSUSE:Leap:15.6:Update\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing
                .file_maintenance_incident(&incident_payload())
                .unwrap(),
            Some(FiledMaintenanceIncident {
                id: "1400001".to_string(),
                superseded: vec![],
            })
        );
        assert_eq!(http.get_calls().len(), 2);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn refile_maintenance_incident_live_files_then_supersedes_in_order() {
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/1397357?withhistory=1",
                "<request creator=\"alice\" id=\"1397357\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" who=\"scarabeus_iv\" when=\"2026-11-29T00:00:00\" /></request>",
            )
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1397357\" creator=\"alice\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing
                .refile_maintenance_incident(&incident_payload(), "1397357")
                .unwrap(),
            Some(FiledMaintenanceIncident {
                id: "1400001".to_string(),
                superseded: vec!["1397357".to_string()],
            })
        );
        // The old incident is open for the same source package,
        // but the refile exempts it: the guard reads it first, then
        // the dedup, then the filing POST, then the supersede POST.
        assert_eq!(http.get_calls().len(), 3);
        let posted = http.post_calls();
        assert_eq!(posted.len(), 2);
        assert_eq!(
            posted[0].0,
            "https://api.opensuse.org/request?cmd=create&addrevision=1"
        );
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
    }

    #[test]
    fn refile_maintenance_incident_supersede_failure_on_an_already_closed_old_request_succeeds() {
        // The old request closes between the refile validation and
        // the supersede: the supersede fails, but the re-read proves
        // it closed, so the shared supersede skips it and the refile
        // succeeds — the way a submit refile converges — instead of
        // failing spuriously on a request that is already gone. The
        // old id joins nothing: it was not superseded by this filing.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let open = incident_request_doc("1397357", "alice", "new");
        let closed = incident_request_doc("1397357", "alice", "superseded");
        let http = FakeHttp::new()
            .with_get_sequence(
                "https://api.opensuse.org/request/1397357?withhistory=1",
                &[&open, &closed],
            )
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1397357\" creator=\"alice\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            )
            .with_post_error(
                "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1400001",
                ErrorKind::AuthFailed,
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        assert_eq!(
            filing
                .refile_maintenance_incident(&incident_payload(), "1397357")
                .unwrap(),
            Some(FiledMaintenanceIncident {
                id: "1400001".to_string(),
                superseded: vec![],
            })
        );
        // The validation read and the already-closed re-read, the
        // pre-create and sweep search reads; the create and the
        // failed supersede attempt.
        assert_eq!(http.get_calls().len(), 4);
        assert_eq!(http.post_calls().len(), 2);
    }

    #[test]
    fn file_maintenance_incident_live_supersedes_an_open_own_incident() {
        // An open incident from the authenticated user is superseded
        // with the new one, like osc — file first, then supersede.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new()
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1399001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1399001?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing
                .file_maintenance_incident(&incident_payload())
                .unwrap(),
            Some(FiledMaintenanceIncident {
                id: "1400001".to_string(),
                superseded: vec!["1399001".to_string()],
            })
        );
        // The single-snapshot dedup search ran, then the sweep
        // search on the same URL, then the filing POST, then the
        // supersede POST.
        assert_eq!(http.get_calls().len(), 2);
        let posted = http.post_calls();
        assert_eq!(posted.len(), 2);
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request/1399001?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
    }

    #[test]
    fn file_maintenance_incident_pre_create_check_reads_one_snapshot() {
        // The race the live three-way convergence failure hit: the
        // pre-create check read the open list, then read the own
        // list, and an incident a concurrent filing superseded
        // between the two reads was open in the first and gone in
        // the second — so the difference read as foreign and the
        // filing refused a duplicate that no longer stood. One
        // search, one snapshot: the open list and the ownership
        // partition come from the same response, so a vanished
        // incident supersedes instead of refusing.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let own = "<collection matches=\"1\"><request id=\"1399001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>";
        let http = FakeHttp::new()
            .with_get_sequence(
                &search_url,
                &[own, "<collection matches=\"0\"></collection>"],
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1399001?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing
                .file_maintenance_incident(&incident_payload())
                .unwrap(),
            Some(FiledMaintenanceIncident {
                id: "1400001".to_string(),
                superseded: vec!["1399001".to_string()],
            })
        );
        // The pre-create search, then the sweep search: two reads.
        assert_eq!(http.get_calls().len(), 2);
        let posted = http.post_calls();
        assert_eq!(posted.len(), 2);
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request/1399001?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
    }

    #[test]
    fn file_maintenance_incident_pre_create_check_refuses_only_the_foreign_incident() {
        // One snapshot, one partition: an own incident and a foreign
        // one in the same response refuse citing the foreign id
        // only — the own incident is never reported as blocking.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new().with_get(
            &search_url,
            "<collection matches=\"2\"><request id=\"1399001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request><request id=\"1399003\" creator=\"bob\"><action type=\"maintenance_incident\"><source project=\"home:bob:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_maintenance_incident(&incident_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(
            err.to_string().contains("1399003"),
            "the error must name the foreign incident: {err}",
        );
        assert!(
            !err.to_string().contains("1399001"),
            "the error must not name the own incident: {err}",
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_maintenance_incident_supersedes_one_incident_covering_two_packages_once() {
        // One open incident covering two source packages is
        // superseded once, not once per package.
        let foo_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let bar_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='bar'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        // The same incident id covers both packages — one action
        // per source package, under one request id.
        let foo_incident =
            "<collection matches=\"1\"><request id=\"1399001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>";
        let bar_incident =
            "<collection matches=\"1\"><request id=\"1399001\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"bar\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>";
        let http = FakeHttp::new()
            .with_get(&foo_url, foo_incident)
            .with_get(&bar_url, bar_incident)
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1399001?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = MaintenanceIncidentPayload::new(
            "home:alice:branches:OBS_Maintained:foo",
            &["foo", "bar"],
            "openSUSE:Maintenance",
            "Maintenance incident for foo and bar",
        )
        .expect("test incident payload");
        assert_eq!(
            filing.file_maintenance_incident(&payload).unwrap(),
            Some(FiledMaintenanceIncident {
                id: "1400001".to_string(),
                superseded: vec!["1399001".to_string()],
            })
        );
        let posted = http.post_calls();
        assert_eq!(posted.len(), 2);
    }

    #[test]
    fn refile_maintenance_incident_supersedes_another_open_own_incident_too() {
        // A refile supersedes the named old request AND any other
        // open own incident for the same identity: the auto-superseded
        // ids first, then the old id.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/1397357?withhistory=1",
                "<request creator=\"alice\" id=\"1397357\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" who=\"scarabeus_iv\" when=\"2026-11-29T00:00:00\" /></request>",
            )
            .with_get(
                &search_url,
                "<collection matches=\"2\"><request id=\"1397357\" creator=\"alice\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request><request id=\"1399002\" creator=\"scarabeus_iv\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1399002?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            )
            .with_post(
                "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing
                .refile_maintenance_incident(&incident_payload(), "1397357")
                .unwrap(),
            Some(FiledMaintenanceIncident {
                id: "1400001".to_string(),
                superseded: vec!["1399002".to_string(), "1397357".to_string()],
            })
        );
        // The filing POST, then the auto-supersede, then the refile
        // supersede of the named old request.
        let posted = http.post_calls();
        assert_eq!(posted.len(), 3);
        assert_eq!(
            posted[1].0,
            "https://api.opensuse.org/request/1399002?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
        assert_eq!(
            posted[2].0,
            "https://api.opensuse.org/request/1397357?cmd=changestate&newstate=superseded&superseded_by=1400001"
        );
    }

    #[test]
    fn refile_maintenance_incident_dry_run_returns_none_and_records_both_steps() {
        // The pre-create check runs on the dry-run path too: the old
        // request is read and the incident search runs, so the filing
        // line carries no "unverified" qualifier. The refile
        // supersede note keeps its qualifier: it is recorded by the
        // refile wrapper, not by the check.
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/request/1397357?withhistory=1",
                "<request creator=\"alice\" id=\"1397357\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" who=\"alice\" when=\"2026-11-29T00:00:00\" /></request>",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = incident_payload();
        assert_eq!(
            filing
                .refile_maintenance_incident(&payload, "1397357")
                .unwrap(),
            None
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.post_calls().is_empty());
        assert!(dry.plan().iter().any(|line| line
            == "[dry-run] would: file maintenance incident request for home:alice:branches:OBS_Maintained:foo/foo to openSUSE:Maintenance"));
        assert!(dry.plan().iter().any(|line| line
            == "[dry-run] would: supersede maintenance incident request 1397357 with the new request (unverified: dry-run does not check the old request is open for this target)"));
    }

    #[test]
    fn refile_maintenance_incident_refuses_old_id_for_another_target() {
        // A mistyped --supersede naming an incident for another
        // maintenance project refuses before anything is filed: no
        // filing POST, no dedup search, no supersede.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/1397357?withhistory=1",
            "<request creator=\"alice\" id=\"1397357\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance:9999\" /></action><state name=\"new\" who=\"alice\" when=\"2026-11-29T00:00:00\" /></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .refile_maintenance_incident(&incident_payload(), "1397357")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("1397357"), "error names the old id");
        assert!(
            err.context.contains("openSUSE:Maintenance:9999"),
            "error names the old request's target: {}",
            err.context
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn refile_maintenance_incident_refuses_old_id_for_another_package() {
        // The named old request is an open incident for another
        // source package: superseding it would link an unrelated
        // incident, so the refile refuses before filing.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/1397357?withhistory=1",
            "<request creator=\"alice\" id=\"1397357\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"bar\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" who=\"alice\" when=\"2026-11-29T00:00:00\" /></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .refile_maintenance_incident(&incident_payload(), "1397357")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("1397357"), "error names the old id");
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn refile_maintenance_incident_refuses_closed_old_id() {
        // The named old request is for the target but already
        // accepted: superseding it would fail after filing, so the
        // refile refuses before anything is filed.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/1397357?withhistory=1",
            "<request creator=\"alice\" id=\"1397357\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"accepted\" who=\"alice\" when=\"2026-11-29T00:00:00\" /></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .refile_maintenance_incident(&incident_payload(), "1397357")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.context.contains("1397357"), "error names the old id");
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn refile_maintenance_incident_refuses_old_id_without_incident_action() {
        // The named old request is open but carries no maintenance
        // incident action — a submit request for the package — so it
        // names no incident and the refile refuses before filing.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/request/1397357?withhistory=1",
            "<request creator=\"alice\" id=\"1397357\"><action type=\"submit\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" package=\"foo\" /></action><state name=\"new\" who=\"alice\" when=\"2026-11-29T00:00:00\" /></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .refile_maintenance_incident(&incident_payload(), "1397357")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains("no maintenance incident action"),
            "error names the missing action: {}",
            err.context
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn refile_maintenance_incident_refuses_missing_old_id() {
        // The named old request does not exist: the read fails with
        // NotFound before anything is filed — no filing POST, no
        // supersede.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/request/1397357?withhistory=1",
            ErrorKind::NotFound,
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .refile_maintenance_incident(&incident_payload(), "1397357")
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
        assert!(http.post_calls().is_empty());
    }

    /// The source listing URL for `package` in the test incident
    /// project, built the way the client builds it.
    fn release_source_listing_url(package: &str) -> String {
        format!("https://api.opensuse.org/source/openSUSE:Maintenance:1234/{package}")
    }

    /// The file listing of a non-patchinfo incident package: no
    /// `_patchinfo` entry, so the release check covers the target's
    /// prefix family.
    const RELEASE_SOURCE_LISTING: &str = "<directory name=\"foo.openSUSE_Leap_15.6_Update\" rev=\"3\" vrev=\"1\" srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"foo.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"1234\" mtime=\"1700000000\"/></directory>";

    /// The file listing of the `patchinfo` incident package: the
    /// `_patchinfo` entry makes the release check exact-only.
    const PATCHINFO_SOURCE_LISTING: &str = "<directory name=\"patchinfo\" rev=\"3\" vrev=\"1\" srcmd5=\"0123456789abcdef0123456789abcdef\"><entry name=\"_patchinfo\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"1234\" mtime=\"1700000000\"/></directory>";

    #[test]
    fn file_maintenance_release_dry_run_checks_for_an_open_release() {
        // The open-release check runs on the dry-run path too: the
        // source listing and the search run first, and the plan
        // carries no "unverified" qualifier once they found nothing
        // open.
        let search_url = action_match_url(
            "maintenance_release",
            &["target/@project='openSUSE:Leap:15.6:Update'"],
        );
        let http = FakeHttp::new()
            .with_get(
                &release_source_listing_url("foo.openSUSE_Leap_15.6_Update"),
                RELEASE_SOURCE_LISTING,
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = release_payload();
        assert_eq!(filing.file_maintenance_release(&payload).unwrap(), None);
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: file maintenance release request for openSUSE:Maintenance:1234/foo.openSUSE_Leap_15.6_Update to openSUSE:Leap:15.6:Update"
                    .to_string(),
                "[dry-run] --- would-be maintenance release request (dry-run) ---".to_string(),
                "[dry-run] source: openSUSE:Maintenance:1234/foo.openSUSE_Leap_15.6_Update"
                    .to_string(),
                "[dry-run] target: openSUSE:Leap:15.6:Update/foo".to_string(),
                "[dry-run] description: Maintenance release for foo".to_string(),
                format!("[dry-run] {}", payload.to_xml()),
                "[dry-run] --- end of would-be maintenance release request ---".to_string(),
            ]
        );
    }

    #[test]
    fn file_maintenance_release_live_files_with_add_revision() {
        let search_url = action_match_url(
            "maintenance_release",
            &["target/@project='openSUSE:Leap:15.6:Update'"],
        );
        let http = FakeHttp::new()
            .with_get(
                &release_source_listing_url("foo.openSUSE_Leap_15.6_Update"),
                RELEASE_SOURCE_LISTING,
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = release_payload();
        assert_eq!(
            filing.file_maintenance_release(&payload).unwrap(),
            Some("1400001".to_string())
        );
        // The source listing and the dedup search ran first, then the
        // filing POST — with addrevision=1, which pins source_rev to
        // the filed source. No post-create sweep: a release is filed
        // once per incident, so an open duplicate refuses instead of
        // being superseded.
        assert_eq!(http.get_calls().len(), 2);
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        assert_eq!(
            posted[0].0,
            "https://api.opensuse.org/request?cmd=create&addrevision=1"
        );
        assert_eq!(posted[0].1, payload.to_xml());
    }

    #[test]
    fn file_maintenance_release_live_refuses_when_open_release_exists() {
        let search_url = action_match_url(
            "maintenance_release",
            &["target/@project='openSUSE:Leap:15.6:Update'"],
        );
        let http = FakeHttp::new()
            .with_get(
                &release_source_listing_url("foo.openSUSE_Leap_15.6_Update"),
                RELEASE_SOURCE_LISTING,
            )
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1399001\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_maintenance_release(&release_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(
            err.context
                .contains("decline the open request first, then file again"),
            "refusal names the remedy: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_maintenance_release_live_files_when_open_release_targets_another_package() {
        // The dedup keys on the server's release identity
        // (`uniq_key`: target project and package): an open release
        // of the same source package to the same target project
        // under another target package is a different release, not
        // a duplicate to refuse. The search returns every open
        // release in the project and the shape narrows: the open
        // release below targets `unrelated`, so it does not block a
        // filing for `other`.
        let search_url = action_match_url(
            "maintenance_release",
            &["target/@project='openSUSE:Leap:15.6:Update'"],
        );
        let http = FakeHttp::new()
            .with_get(
                &release_source_listing_url("foo.openSUSE_Leap_15.6_Update"),
                RELEASE_SOURCE_LISTING,
            )
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1399001\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"unrelated.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"unrelated\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo.openSUSE_Leap_15.6_Update"],
            "openSUSE:Leap:15.6:Update",
            &["other"],
            "Maintenance release for foo",
        )
        .expect("test release payload");
        assert_eq!(
            filing.file_maintenance_release(&payload).unwrap(),
            Some("1400001".to_string())
        );
        assert_eq!(http.get_calls().len(), 2);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_maintenance_release_live_refuses_when_another_source_targets_the_same_package() {
        // The source is not part of the server's release identity:
        // a release of another source package to the same target
        // package collides on `uniq_key` and refuses.
        let search_url = action_match_url(
            "maintenance_release",
            &["target/@project='openSUSE:Leap:15.6:Update'"],
        );
        let http = FakeHttp::new()
            .with_get(
                &release_source_listing_url("bar.openSUSE_Leap_15.6_Update"),
                RELEASE_SOURCE_LISTING,
            )
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1399001\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"bar.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["bar.openSUSE_Leap_15.6_Update"],
            "openSUSE:Leap:15.6:Update",
            &["foo"],
            "Maintenance release for bar",
        )
        .expect("test release payload");
        let err = filing.file_maintenance_release(&payload).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(
            err.context
                .contains("decline the open request first, then file again"),
            "refusal names the remedy: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_maintenance_release_live_refuses_when_open_release_targets_prefixed_package() {
        // The server refuses a release when an open release targets
        // the same prefix (`BsRequestActionMaintenanceRelease`:
        // `target_package like '<prefix>.%'` — the incident
        // extension files releases under
        // `<package>.<incident-number>`): the exact-match dedup
        // alone would file and meet the server's 400.
        let search_url = action_match_url(
            "maintenance_release",
            &["target/@project='openSUSE:Leap:15.6:Update'"],
        );
        let http = FakeHttp::new()
            .with_get(
                &release_source_listing_url("foo.openSUSE_Leap_15.6_Update"),
                RELEASE_SOURCE_LISTING,
            )
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1399001\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo.19707\" /></action><state name=\"new\" /></request></collection>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_maintenance_release(&release_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(
            err.context
                .contains("decline the open request first, then file again"),
            "refusal names the remedy: {err}"
        );
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_maintenance_release_live_files_when_open_release_targets_prefixed_patchinfo() {
        // A patchinfo source refuses on the exact target only: an
        // open release under `patchinfo.<incident-number>` does not
        // block filing the patchinfo release itself.
        let search_url = action_match_url(
            "maintenance_release",
            &["target/@project='openSUSE:Leap:15.6:Update'"],
        );
        let http = FakeHttp::new()
            .with_get(
                &release_source_listing_url("patchinfo"),
                PATCHINFO_SOURCE_LISTING,
            )
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1399001\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"patchinfo\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"patchinfo.19707\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["patchinfo"],
            "openSUSE:Leap:15.6:Update",
            &["patchinfo"],
            "Maintenance release for patchinfo",
        )
        .expect("test release payload");
        assert_eq!(
            filing.file_maintenance_release(&payload).unwrap(),
            Some("1400001".to_string())
        );
        assert_eq!(http.get_calls().len(), 2);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_maintenance_release_live_refuses_without_credentials_before_any_request() {
        // Live filing without credentials fails fast: the patchinfo
        // listing would fall back to the public route, so a hidden
        // incident's public NotFound would mask the real
        // missing-credentials error. No request of any kind goes out.
        let http = FakeHttp::new();
        let obs = ObsClient::new(&http);
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_maintenance_release(&release_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.context.contains("requires OBS credentials"),
            "refusal names the missing credentials: {err}"
        );
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_maintenance_release_live_searches_once_for_two_actions() {
        // One project-wide search for the whole filing: both actions
        // share the target project, and the search leaves the target
        // package out, so the body is identical per action — only the
        // per-action patchinfo listing repeats.
        let search_url = action_match_url(
            "maintenance_release",
            &["target/@project='openSUSE:Leap:15.6:Update'"],
        );
        let http = FakeHttp::new()
            .with_get(
                &release_source_listing_url("foo.openSUSE_Leap_15.6_Update"),
                RELEASE_SOURCE_LISTING,
            )
            .with_get(
                &release_source_listing_url("bar.openSUSE_Leap_15.6_Update"),
                RELEASE_SOURCE_LISTING,
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &[
                "foo.openSUSE_Leap_15.6_Update",
                "bar.openSUSE_Leap_15.6_Update",
            ],
            "openSUSE:Leap:15.6:Update",
            &[],
            "Maintenance release for foo and bar",
        )
        .expect("test release payload");
        assert_eq!(
            filing.file_maintenance_release(&payload).unwrap(),
            Some("1400001".to_string())
        );
        let gets = http.get_calls();
        assert_eq!(gets.len(), 3);
        assert_eq!(
            gets.iter().filter(|(url, _)| url == &search_url).count(),
            1,
            "the dedup search runs once, not once per action"
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_maintenance_release_live_files_when_dotted_base_sibling_is_open() {
        // Only a numeric last segment is an incident suffix: filing
        // the dotted base `foo.bar` is not blocked by an open
        // release for the sibling `foo.qux`.
        let search_url = action_match_url(
            "maintenance_release",
            &["target/@project='openSUSE:Leap:15.6:Update'"],
        );
        let http = FakeHttp::new()
            .with_get(
                &release_source_listing_url("foo.bar.openSUSE_Leap_15.6_Update"),
                RELEASE_SOURCE_LISTING,
            )
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1399001\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo.qux.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo.qux\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo.bar.openSUSE_Leap_15.6_Update"],
            "openSUSE:Leap:15.6:Update",
            &[],
            "Maintenance release for foo.bar",
        )
        .expect("test release payload");
        assert_eq!(
            filing.file_maintenance_release(&payload).unwrap(),
            Some("1400001".to_string())
        );
    }

    #[test]
    fn file_maintenance_release_live_refuses_when_dotted_base_incident_is_open() {
        // The same family still blocks: an open `foo.bar.19707`
        // refuses a filing for `foo.bar`, and the refusal names
        // the matched member, not the filing target.
        let search_url = action_match_url(
            "maintenance_release",
            &["target/@project='openSUSE:Leap:15.6:Update'"],
        );
        let http = FakeHttp::new()
            .with_get(
                &release_source_listing_url("foo.bar.openSUSE_Leap_15.6_Update"),
                RELEASE_SOURCE_LISTING,
            )
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1399001\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo.bar.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo.bar.19707\" /></action><state name=\"new\" /></request></collection>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = MaintenanceReleasePayload::new(
            "openSUSE:Maintenance:1234",
            &["foo.bar.openSUSE_Leap_15.6_Update"],
            "openSUSE:Leap:15.6:Update",
            &[],
            "Maintenance release for foo.bar",
        )
        .expect("test release payload");
        let err = filing.file_maintenance_release(&payload).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(
            err.context
                .contains("openSUSE:Leap:15.6:Update/foo.bar.19707 (1399001)"),
            "refusal names the matched family member: {err}"
        );
        assert!(
            err.context
                .contains("decline the open request first, then file again"),
            "refusal names the remedy: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_maintenance_release_live_refuses_when_open_release_is_multi_action() {
        // An open release with one action per source package refuses
        // a filing for its second package — and refuses cleanly: the
        // member-naming scan must reach the matching second action,
        // not panic on the non-matching first.
        let search_url = action_match_url(
            "maintenance_release",
            &["target/@project='openSUSE:Leap:15.6:Update'"],
        );
        let http = FakeHttp::new()
            .with_get(
                &release_source_listing_url("foo.openSUSE_Leap_15.6_Update"),
                RELEASE_SOURCE_LISTING,
            )
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1399001\" creator=\"alice\"><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"bar.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"bar.19707\" /></action><action type=\"maintenance_release\"><source project=\"openSUSE:Maintenance:1234\" package=\"foo.openSUSE_Leap_15.6_Update\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo.19707\" /></action><state name=\"new\" /></request></collection>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_maintenance_release(&release_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(
            err.context
                .contains("openSUSE:Leap:15.6:Update/foo.19707 (1399001)"),
            "refusal names the matched family member: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_release_dry_run_checks_for_an_open_release() {
        // The open-release check runs on the dry-run path too: the
        // plan carries no "unverified" qualifier once the searches
        // ran and found nothing open.
        let foo_search = action_match_url(
            "release",
            &["source/@project='home:alice'", "source/@package='foo'"],
        );
        let bar_search = action_match_url(
            "release",
            &["source/@project='home:alice'", "source/@package='bar'"],
        );
        let http = FakeHttp::new()
            .with_get(&foo_search, "<collection matches=\"0\"></collection>")
            .with_get(&bar_search, "<collection matches=\"0\"></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = plain_release_payload();
        assert_eq!(filing.file_release(&payload).unwrap(), None);
        assert_eq!(http.get_calls().len(), 2);
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: file release request for home:alice/foo, home:alice/bar"
                    .to_string(),
                "[dry-run] --- would-be release request (dry-run) ---".to_string(),
                "[dry-run] source: home:alice/foo".to_string(),
                "[dry-run] source: home:alice/bar".to_string(),
                "[dry-run] target: resolved by the server from the source project's release targets (unverified: dry-run does not read the server)"
                    .to_string(),
                "[dry-run] description: Release foo and bar".to_string(),
                format!("[dry-run] {}", payload.to_xml()),
                "[dry-run] --- end of would-be release request ---".to_string(),
            ]
        );
    }

    #[test]
    fn file_release_dry_run_project_level_names_the_project_only() {
        let search_url = action_match_url("release", &["source/@project='home:alice'"]);
        let http = FakeHttp::new().with_get(&search_url, "<collection matches=\"0\"></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = ReleasePayload::new("home:alice", &[], "Release everything")
            .expect("test release payload");
        assert_eq!(filing.file_release(&payload).unwrap(), None);
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan()[0],
            "[dry-run] would: file release request for home:alice"
        );
        assert!(dry
            .plan()
            .iter()
            .any(|line| line == "[dry-run] source: home:alice"));
    }

    #[test]
    fn file_release_dry_run_without_credentials_skips_the_open_release_check() {
        // Without credentials a dry-run cannot run the search: the
        // plan records the skip and keeps the "unverified" qualifier
        // instead of failing closed.
        let http = FakeHttp::new();
        let obs = ObsClient::new(&http);
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = plain_release_payload();
        assert_eq!(filing.file_release(&payload).unwrap(), None);
        assert!(http.get_calls().is_empty());
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan()[0],
            "[dry-run] open-release check skipped: no OBS credentials in dry-run; the live filing checks for an open release targeting the same source first"
        );
        assert_eq!(
            dry.plan()[1],
            "[dry-run] would: file release request for home:alice/foo, home:alice/bar (unverified: dry-run does not check for an open release targeting the same source)"
        );
    }

    #[test]
    fn file_release_live_files_with_add_revision() {
        let search_url = action_match_url(
            "release",
            &["source/@project='home:alice'", "source/@package='foo'"],
        );
        let http = FakeHttp::new()
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = ReleasePayload::new("home:alice", &["foo"], "Release foo")
            .expect("test release payload");
        assert_eq!(
            filing.file_release(&payload).unwrap(),
            Some("1400001".to_string())
        );
        // The dedup search ran first, then the filing POST — with
        // addrevision=1, which pins source_rev to the filed source.
        // No post-create sweep: a release is filed once per source,
        // so an open duplicate refuses instead of being superseded.
        assert_eq!(http.get_calls().len(), 1);
        let posted = http.post_calls();
        assert_eq!(posted.len(), 1);
        assert_eq!(
            posted[0].0,
            "https://api.opensuse.org/request?cmd=create&addrevision=1"
        );
        assert_eq!(posted[0].1, payload.to_xml());
    }

    #[test]
    fn file_release_live_files_project_level_with_source_only_search() {
        let search_url = action_match_url("release", &["source/@project='home:alice'"]);
        let http = FakeHttp::new()
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = ReleasePayload::new("home:alice", &[], "Release everything")
            .expect("test release payload");
        assert_eq!(
            filing.file_release(&payload).unwrap(),
            Some("1400001".to_string())
        );
        assert_eq!(http.get_calls().len(), 1);
        assert_eq!(http.post_calls().len(), 1);
        assert_eq!(http.post_calls()[0].1, payload.to_xml());
    }

    #[test]
    fn file_release_live_refuses_when_open_release_exists() {
        let search_url = action_match_url(
            "release",
            &["source/@project='home:alice'", "source/@package='foo'"],
        );
        let http = FakeHttp::new().with_get(
            &search_url,
            "<collection matches=\"1\"><request id=\"1399001\" creator=\"alice\"><action type=\"release\"><source project=\"home:alice\" package=\"foo\" /><target project=\"openSUSE:Leap:15.6:Update\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = ReleasePayload::new("home:alice", &["foo"], "Release foo")
            .expect("test release payload");
        let err = filing.file_release(&payload).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(
            err.context
                .contains("decline the open request first, then file again"),
            "refusal names the remedy: {err}"
        );
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_release_live_surfaces_missing_action_refusal() {
        // A source project with no release target: the server 400s
        // the create with `missing_action`, and the filing surfaces
        // the refusal with the server's summary — it is not
        // swallowed or rewritten into a generic create failure. The
        // remedy (add a manual release target) lives in the docs and
        // the `file_release` doc comment, not in the error: the
        // server's summary is the diagnosis.
        let search_url = action_match_url(
            "release",
            &["source/@project='home:alice'", "source/@package='foo'"],
        );
        let http = FakeHttp::new()
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post_error_text(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                ErrorKind::InvalidInput,
                "The request contains no actions. Submit requests without source changes may have skipped!",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = ReleasePayload::new("home:alice", &["foo"], "Release foo")
            .expect("test release payload");
        let err = filing.file_release(&payload).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.context.contains(
                "The request contains no actions. Submit requests without source changes may have skipped!",
            ),
            "refusal carries the server's summary: {err}"
        );
        assert_eq!(http.get_calls().len(), 1);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_change_devel_live_returns_id() {
        let search_url = action_match_url(
            "change_devel",
            &[
                "target/@project='openSUSE:Factory'",
                "target/@package='foo'",
            ],
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                "<package name=\"foo\" project=\"devel:languages:python\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file_change_devel(&change_devel_payload()).unwrap(),
            Some("1400001".to_string())
        );
        assert_eq!(http.get_calls().len(), 3);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_change_devel_refuses_a_git_backed_source_to_factory() {
        // A git-backed source cannot be recorded by a change_devel
        // request: the Factory maintainers decline it, and the
        // record lives in the git file. The refusal runs before
        // the dry-run gate, so a dry-run plan never prints "would
        // file" for it — and before the open-request search, so no
        // search is issued.
        let http = FakeHttp::new().with_get(
            "https://api.opensuse.org/source/devel:openSUSE:Factory/hwdata/_meta",
            "<package name=\"hwdata\" project=\"devel:openSUSE:Factory\"><scmsync>https://src.opensuse.org/openSUSE/hwdata#main</scmsync></package>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = ChangeDevelPayload::new(
            "devel:openSUSE:Factory",
            "hwdata",
            "openSUSE:Factory",
            "hwdata",
            "Record devel:openSUSE:Factory as the devel project of openSUSE:Factory/hwdata",
        )
        .expect("test change devel payload");
        let err = filing.file_change_devel(&payload).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            err.to_string().contains(
                "refusing to file change devel for devel:openSUSE:Factory/hwdata to openSUSE:Factory/hwdata: the source package is git-backed (scmsync), so its devel record is maintained in openSUSE:Factory pkgs/_meta/devel_packages, not by a change_devel request"
            ),
            "error: {err}"
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn file_change_devel_dry_run_refuses_when_git_backed_status_is_unknown() {
        // Without credentials the meta read is public: a hidden
        // git-backed source 404s, which proves nothing — the live
        // run with credentials would refuse the filing. The
        // dry-run fails closed instead of planning a filing the
        // live run refuses: no plan, no search, no post.
        let http = FakeHttp::new().with_get_error(
            "https://api.opensuse.org/public/source/devel:openSUSE:Factory/hwdata/_meta",
            ErrorKind::NotFound,
        );
        let obs = ObsClient::new(&http);
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = ChangeDevelPayload::new(
            "devel:openSUSE:Factory",
            "hwdata",
            "openSUSE:Factory",
            "hwdata",
            "Record devel:openSUSE:Factory as the devel project of openSUSE:Factory/hwdata",
        )
        .expect("test change devel payload");
        let err = filing.file_change_devel(&payload).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        assert!(
            err.to_string().contains(
                "refusing to plan change devel for devel:openSUSE:Factory/hwdata to openSUSE:Factory/hwdata: the git-backed status of the source package cannot be determined without credentials"
            ),
            "error: {err}"
        );
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn file_change_devel_dry_run_checks_for_an_open_request() {
        // The open change-devel check runs on the dry-run path too:
        // the search runs first, and the plan carries no
        // "unverified" qualifier once it found nothing open. A
        // non-Factory target skips the git-backed check, so only
        // the dedup search runs.
        let search_url = action_match_url(
            "change_devel",
            &[
                "target/@project='devel:languages:ruby'",
                "target/@package='foo'",
            ],
        );
        let http = FakeHttp::new().with_get(&search_url, "<collection matches=\"0\"></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let payload = ChangeDevelPayload::new(
            "devel:languages:python",
            "foo",
            "devel:languages:ruby",
            "foo",
            "Move foo to ruby",
        )
        .expect("test change devel payload");
        assert_eq!(filing.file_change_devel(&payload).unwrap(), None);
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan()[0],
            "[dry-run] would: file change devel request for devel:languages:python/foo to devel:languages:ruby/foo"
        );
    }

    #[test]
    fn file_change_devel_live_refuses_when_open_request_exists() {
        let search_url = action_match_url(
            "change_devel",
            &[
                "target/@project='openSUSE:Factory'",
                "target/@package='foo'",
            ],
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                "<package name=\"foo\" project=\"devel:languages:python\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get(
            &search_url,
            "<collection matches=\"1\"><request id=\"1399002\" creator=\"alice\"><action type=\"change_devel\"><source project=\"devel:languages:python\" package=\"foo\" /><target project=\"openSUSE:Factory\" package=\"foo\" /></action><state name=\"review\" /></request></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_change_devel(&change_devel_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_change_devel_live_refuses_when_open_request_names_other_source() {
        // The server's change-devel identity is the target alone, so
        // an open request naming another new devel blocks too.
        let search_url = action_match_url(
            "change_devel",
            &[
                "target/@project='openSUSE:Factory'",
                "target/@package='foo'",
            ],
        );
        let http = FakeHttp::new()
            .with_get(
                "https://api.opensuse.org/source/devel:languages:python/foo/_meta",
                "<package name=\"foo\" project=\"devel:languages:python\"><title>Foo package</title></package>",
            )
            .with_get_error(
                "https://api.opensuse.org/source/devel:languages:python/foo/_scmsync.obsinfo",
                ErrorKind::NotFound,
            )
            .with_get(
            &search_url,
            "<collection matches=\"1\"><request id=\"1399002\" creator=\"alice\"><action type=\"change_devel\"><source project=\"devel:languages:go\" package=\"foo\" /><target project=\"openSUSE:Factory\" package=\"foo\" /></action><state name=\"review\" /></request></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_change_devel(&change_devel_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn add_role_payload_to_xml_renders_target_person_and_description() {
        let payload = add_role_payload();
        let xml = payload.to_xml();
        assert!(xml.contains("<target project=\"openSUSE:Factory\" package=\"foo\" />"));
        assert!(xml.contains("<person name=\"alice\" role=\"maintainer\" />"));
        assert!(!xml.contains("<group "));
        assert!(xml.contains("<description>Grant alice the maintainer role on foo</description>"));
        assert!(payload.validate_xml().is_ok());
    }

    #[test]
    fn add_role_payload_project_level_omits_the_package() {
        let payload = AddRolePayload::new(
            "openSUSE:Factory",
            None,
            None,
            Some(("factory-maintainers", "maintainer")),
            "Grant the group the maintainer role",
        )
        .unwrap();
        let xml = payload.to_xml();
        assert!(xml.contains("<target project=\"openSUSE:Factory\" />"));
        assert!(xml.contains("<group name=\"factory-maintainers\" role=\"maintainer\" />"));
        assert!(payload.validate_xml().is_ok());
    }

    #[test]
    fn add_role_payload_rejects_no_grantee_and_empty_description() {
        assert!(
            AddRolePayload::new("openSUSE:Factory", Some("foo"), None, None, "Grant nothing",)
                .is_err()
        );
        assert!(AddRolePayload::new(
            "openSUSE:Factory",
            Some("foo"),
            Some(("alice", "maintainer")),
            None,
            "   ",
        )
        .is_err());
        assert!(AddRolePayload::new(
            "openSUSE:Factory",
            Some("foo"),
            Some(("alice", "")),
            None,
            "Grant alice nothing",
        )
        .is_err());
    }

    #[test]
    fn file_add_role_live_returns_id() {
        let search_url = ADD_ROLE_SEARCH_URL;
        let http = FakeHttp::new()
            .with_get(search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing.file_add_role(&add_role_payload()).unwrap(),
            Some("1400001".to_string())
        );
        assert_eq!(http.get_calls().len(), 1);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_add_role_live_refuses_when_open_request_exists() {
        let search_url = ADD_ROLE_SEARCH_URL;
        let http = FakeHttp::new().with_get(
            search_url,
            "<collection matches=\"1\"><request id=\"1399002\" creator=\"alice\"><action type=\"add_role\"><target project=\"openSUSE:Factory\" package=\"foo\" /><person name=\"bob\" role=\"reviewer\" /></action><state name=\"review\" /></request></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file_add_role(&add_role_payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_add_role_project_level_searches_the_project_only() {
        let search_url = ADD_ROLE_PROJECT_SEARCH_URL;
        let http = FakeHttp::new()
            .with_get(search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let payload = AddRolePayload::new(
            "openSUSE:Factory",
            None,
            Some(("alice", "maintainer")),
            None,
            "Grant alice the maintainer role on Factory",
        )
        .unwrap();
        assert_eq!(
            filing.file_add_role(&payload).unwrap(),
            Some("1400001".to_string())
        );
        assert_eq!(http.get_calls().len(), 1);
    }

    #[test]
    fn file_add_role_dry_run_checks_for_an_open_add_role() {
        // The open add-role check runs on the dry-run path too: the
        // search runs first, and the plan carries no "unverified"
        // qualifier once it found nothing open.
        let http = FakeHttp::new().with_get(
            ADD_ROLE_SEARCH_URL,
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(true);
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        assert_eq!(filing.file_add_role(&add_role_payload()).unwrap(), None);
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan(),
            vec![
                "[dry-run] would: file add-role request for openSUSE:Factory/foo"
                    .to_string(),
                "[dry-run] --- would-be add-role request (dry-run) ---".to_string(),
                "[dry-run] target: openSUSE:Factory/foo".to_string(),
                "[dry-run] person: alice as maintainer".to_string(),
                "[dry-run] description: Grant alice the maintainer role on foo".to_string(),
                "[dry-run] <request>\n  <action type=\"add_role\">\n    <target project=\"openSUSE:Factory\" package=\"foo\" />\n    <person name=\"alice\" role=\"maintainer\" />\n  </action>\n  <description>Grant alice the maintainer role on foo</description>\n</request>"
                    .to_string(),
                "[dry-run] --- end of would-be add-role request ---".to_string(),
            ]
        );
    }

    /// The devel-package search URL `file_delete_request` builds
    /// for an `openSUSE:Factory/foo` package target, written out in
    /// full: the test pins the exact URL the client sends.
    const DELETE_DEVEL_SEARCH_URL: &str = "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27openSUSE%3AFactory%27%20and%20devel%2F%40package%3D%27foo%27";

    #[test]
    fn file_delete_request_live_returns_id_for_package() {
        let search_url = action_match_url("delete", &["target/@project='openSUSE:Factory'"]);
        let http = FakeHttp::new()
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "zzz-unrelated devel:zzz-unrelated\n",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(
                DELETE_DEVEL_SEARCH_URL,
                "<collection matches=\"0\"></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing
                .file_delete_request(&delete_package_payload())
                .unwrap(),
            Some("1400001".to_string())
        );
        // The dedup search ran first, then the devel search and
        // the index file it unions in.
        assert_eq!(http.get_calls().len(), 3);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_delete_request_dry_run_checks_for_an_open_delete() {
        // The open-delete check and the devel guard run on the
        // dry-run path too: the searches run first, and the plan
        // carries no "unverified" qualifier once they found nothing
        // open and no dependents.
        let search_url = action_match_url("delete", &["target/@project='openSUSE:Factory'"]);
        let http = FakeHttp::new()
            .with_get(
                crate::obs::devel_packages::DEVEL_PACKAGES_URL,
                "zzz-unrelated devel:zzz-unrelated\n",
            )
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(
                DELETE_DEVEL_SEARCH_URL,
                "<collection matches=\"0\"></collection>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        assert_eq!(
            filing
                .file_delete_request(&delete_package_payload())
                .unwrap(),
            None
        );
        assert_eq!(http.get_calls().len(), 3);
        assert!(http.post_calls().is_empty());
        assert_eq!(
            dry.plan()[0],
            "[dry-run] would: file delete request for openSUSE:Factory/foo"
        );
    }

    #[test]
    fn file_delete_request_live_refuses_when_open_delete_exists() {
        let search_url = action_match_url("delete", &["target/@project='openSUSE:Factory'"]);
        let http = FakeHttp::new().with_get(
            &search_url,
            "<collection matches=\"1\"><request id=\"1399003\" creator=\"alice\"><action type=\"delete\"><target project=\"openSUSE:Factory\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_delete_request(&delete_package_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_delete_request_live_refuses_when_target_is_a_devel_package() {
        // The package is the devel package of
        // openSUSE:Leap:15.6:Update/foo: filing is refused and no
        // request is created, so accepting it cannot delete the
        // dependent's devel package.
        let search_url = action_match_url("delete", &["target/@project='openSUSE:Factory'"]);
        let http = FakeHttp::new()
            .with_get(crate::obs::devel_packages::DEVEL_PACKAGES_URL, "zzz-unrelated devel:zzz-unrelated\n")
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_get(DELETE_DEVEL_SEARCH_URL, "<collection matches=\"1\"><package name=\"foo\" project=\"openSUSE:Leap:15.6:Update\"><title>Foo package</title></package></collection>");
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_delete_request(&delete_package_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        // The error names the dependent and the way out.
        assert!(err.context.contains("openSUSE:Leap:15.6:Update/foo"));
        assert!(err.context.contains("change_devel"));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_delete_request_live_files_repository_target() {
        // A repository delete has no package in the target: the
        // dedup match carries only the target project, and the parser
        // narrows by shape instead.
        let search_url = action_match_url("delete", &["target/@project='openSUSE:Factory'"]);
        let http = FakeHttp::new()
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing
                .file_delete_request(&delete_repository_payload())
                .unwrap(),
            Some("1400001".to_string())
        );
        assert_eq!(http.get_calls().len(), 1);
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_delete_request_live_refuses_when_open_whole_project_delete_exists() {
        // An open whole-project delete covers every package in the
        // project: filing a package delete under it is refused.
        let search_url = action_match_url("delete", &["target/@project='openSUSE:Factory'"]);
        let http = FakeHttp::new().with_get(
            &search_url,
            "<collection matches=\"1\"><request id=\"1399004\" creator=\"alice\"><action type=\"delete\"><target project=\"openSUSE:Factory\" /></action><state name=\"new\" /></request></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_delete_request(&delete_package_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(err.context.contains("1399004"));
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_delete_request_live_files_whole_project_when_open_package_delete_exists() {
        // The reverse is not a conflict: an open package delete does
        // not block deleting the whole project.
        let search_url = action_match_url("delete", &["target/@project='openSUSE:Factory'"]);
        let http = FakeHttp::new()
            .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1399004\" creator=\"alice\"><action type=\"delete\"><target project=\"openSUSE:Factory\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert_eq!(
            filing
                .file_delete_request(&delete_project_payload())
                .unwrap(),
            Some("1400001".to_string())
        );
        assert_eq!(http.post_calls().len(), 1);
    }

    #[test]
    fn file_delete_request_live_refuses_whole_project_when_open_repository_delete_exists() {
        // A repository delete and a whole-project delete share the
        // server's delete identity, so the open repository delete
        // blocks deleting the whole project.
        let search_url = action_match_url("delete", &["target/@project='openSUSE:Factory'"]);
        let http = FakeHttp::new().with_get(
            &search_url,
            "<collection matches=\"1\"><request id=\"1399004\" creator=\"alice\"><action type=\"delete\"><target project=\"openSUSE:Factory\" repository=\"standard\" /></action><state name=\"new\" /></request></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing
            .file_delete_request(&delete_project_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn maintenance_branch_options_reject_invalid_values() {
        assert!(MaintenanceBranchOptions::new()
            .with_attribute("no-colon")
            .is_err());
        assert!(MaintenanceBranchOptions::new()
            .with_attribute("OBS:")
            .is_err());
        assert!(MaintenanceBranchOptions::new()
            .with_attribute(":Maintained")
            .is_err());
        assert!(MaintenanceBranchOptions::new()
            .with_update_project_attribute("a:b:c")
            .is_err());
        assert!(MaintenanceBranchOptions::new()
            .with_target_project("foo/bar")
            .is_err());
        // The defaults are the server defaults.
        let options = MaintenanceBranchOptions::new();
        assert_eq!(options.attribute, "OBS:Maintained");
        assert_eq!(options.update_project_attribute, "OBS:UpdateProject");
        assert_eq!(options.target_project, None);
    }

    #[test]
    fn debug_file_reports_the_filing_decision() {
        let (debug, lines) = Debug::captured(true, false);
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_debug(debug);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert_eq!(
            got,
            [
                "decision: skipping the open-pull-request warnings for devel:languages:python/foo: no Gitea client wired in".to_string(),
                "decision: proceeding without the scmsync guard for devel:languages:python: the target meta read failed: network_error: a network error occurred (no canned GET response for https://api.opensuse.org/source/devel:languages:python/_meta)"
                    .to_string(),
                "decision: no SCM head reader wired into the filing path; skipping the freshness check for home:scarabeus_iv/foo"
                    .to_string(),
                "decision: no open submit request targets foo; filing".to_string(),
                "decision: skipping the new-dependency check: devel:languages:python is not openSUSE:Factory"
                    .to_string()
            ]
        );
    }

    #[test]
    fn debug_file_reports_the_supersede_decision() {
        let (debug, lines) = Debug::captured(true, false);
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(
                &search_url,
                "<collection matches=\"1\"><request id=\"1398492\" creator=\"scarabeus_iv\"><action type=\"submit\"><source project=\"home:scarabeus_iv\" package=\"foo\" /><target project=\"devel:languages:python\" package=\"foo\" /></action><state name=\"new\" /></request></collection>",
            )
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            )
            .with_post(
                "https://api.opensuse.org/request/1398492?cmd=changestate&newstate=superseded&superseded_by=1400001",
                "<status code=\"ok\" />",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_debug(debug);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec!["1398492".to_string()],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert_eq!(
            got,
            [
                "decision: skipping the open-pull-request warnings for devel:languages:python/foo: no Gitea client wired in".to_string(),
                "decision: proceeding without the scmsync guard for devel:languages:python: the target meta read failed: network_error: a network error occurred (no canned GET response for https://api.opensuse.org/source/devel:languages:python/_meta)"
                    .to_string(),
                "decision: no SCM head reader wired into the filing path; skipping the freshness check for home:scarabeus_iv/foo"
                    .to_string(),
                "decision: filing for foo; superseding open submit request(s) 1398492 with the new request"
                    .to_string(),
                "decision: skipping the new-dependency check: devel:languages:python is not openSUSE:Factory"
                    .to_string()
            ]
        );
    }

    #[test]
    fn debug_file_reports_nothing_when_debug_is_off() {
        let (debug, lines) = Debug::captured(false, false);
        let http = FakeHttp::new();
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let search_url = obs
            .search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
            .unwrap();
        let http = with_filing_spec_versions(
            FakeHttp::new(),
            "home:scarabeus_iv",
            "foo",
            "2.0",
            "devel:languages:python",
            "foo",
            "1.0",
        )
        .with_get(&search_url, "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_debug(debug);
        assert_eq!(
            filing.file(&payload()).unwrap(),
            Some(FiledRequest {
                id: "1400001".to_string(),
                superseded: vec![],
                no_recorded_devel: None,
                freshness: FreshnessOutcome::SkippedNoClient,
            })
        );
        assert!(lines.lock().unwrap().is_empty());
    }

    #[test]
    fn debug_maintenance_incident_reports_the_dedup_decision() {
        let (debug, lines) = Debug::captured(true, false);
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new()
            .with_get(&search_url, "<collection matches=\"0\"></collection>")
            .with_post(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                "<request id=\"1400001\" creator=\"alice\"></request>",
            );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_debug(debug);
        let payload = incident_payload();
        assert_eq!(
            filing.file_maintenance_incident(&payload).unwrap(),
            Some(FiledMaintenanceIncident {
                id: "1400001".to_string(),
                superseded: vec![],
            })
        );
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert_eq!(
            got,
            ["decision: no open maintenance_incident request targets openSUSE:Maintenance for foo; filing"
                .to_string()]
        );
    }

    #[test]
    fn debug_maintenance_incident_reports_the_dedup_refusal() {
        let (debug, lines) = Debug::captured(true, false);
        let search_url = action_match_url(
            "maintenance_incident",
            &[
                "source/@package='foo'",
                "target/@project='openSUSE:Maintenance'",
            ],
        );
        let http = FakeHttp::new().with_get(
            &search_url,
            "<collection matches=\"1\"><request id=\"1399001\" creator=\"alice\"><action type=\"maintenance_incident\"><source project=\"home:alice:branches:OBS_Maintained:foo\" package=\"foo\" /><target project=\"openSUSE:Maintenance\" /></action><state name=\"new\" /></request></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry).with_debug(debug);
        let err = filing
            .file_maintenance_incident(&incident_payload())
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        let got: Vec<String> = lines.lock().unwrap().clone();
        assert_eq!(
            got,
            ["decision: open maintenance_incident request(s) 1399001 already target openSUSE:Maintenance for foo; refusing to file"
                .to_string()]
        );
    }

    /// The search URL the duplicate-forward guard sends for the
    /// test payload's hop, built from the same search: the guard
    /// scopes source/target/type/state server-side.
    fn forward_guard_search_url() -> String {
        let search = RequestSearch::new()
            .source_projects(vec!["home:scarabeus_iv".to_string()])
            .source_packages(vec!["foo".to_string()])
            .target_projects(vec!["devel:languages:python".to_string()])
            .target_packages(vec!["foo".to_string()])
            .types(vec!["submit".to_string()])
            .states(vec![RequestState::New, RequestState::Review]);
        build_url(
            "https://api.opensuse.org",
            &["search", "request"],
            &[("match", &search.match_expr().unwrap())],
        )
    }

    /// One open submit request for a hop, as the search returns it.
    fn forward_request_xml(
        id: u64,
        creator: &str,
        source_project: &str,
        target_project: &str,
    ) -> String {
        format!(
            "<request creator=\"{creator}\" id=\"{id}\"><action type=\"submit\"><source package=\"foo\" project=\"{source_project}\" /><target package=\"foo\" project=\"{target_project}\" /></action><state name=\"new\" when=\"2026-11-30T00:00:00\" who=\"{creator}\" /></request>"
        )
    }

    #[test]
    fn forward_guard_match_expr_scopes_the_hop() {
        // The exact match the guard sends: source and target in
        // one action, open states only, submit actions only.
        let search = RequestSearch::new()
            .source_projects(vec!["home:scarabeus_iv".to_string()])
            .source_packages(vec!["foo".to_string()])
            .target_projects(vec!["devel:languages:python".to_string()])
            .target_packages(vec!["foo".to_string()])
            .types(vec!["submit".to_string()])
            .states(vec![RequestState::New, RequestState::Review]);
        assert_eq!(
            search.match_expr().unwrap(),
            "source[@project='home:scarabeus_iv'] and source[@package='foo'] and target[@project='devel:languages:python'] and target[@package='foo'] and state[@name='new' or @name='review'] and action[@type='submit']"
        );
    }

    #[test]
    fn file_forward_refuses_a_foreign_open_forward() {
        // The python-torch case: a forward filed while an
        // identical one was already open, refused by the server
        // with a 403 — refused here instead, naming the request,
        // before anything is filed.
        let http = FakeHttp::new().with_get(
            &forward_guard_search_url(),
            &format!(
                "<collection matches=\"1\">{}</collection>",
                forward_request_xml(
                    1365356,
                    "alice",
                    "home:scarabeus_iv",
                    "devel:languages:python"
                )
            ),
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.file_forward(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(err.context.contains("1365356"), "{}", err.context);
        assert!(err.context.contains("alice"), "{}", err.context);
        // The guard search ran; nothing was filed.
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
    }

    #[test]
    fn file_forward_dry_run_refuses_a_foreign_open_forward() {
        // The guard runs on the dry-run path too: a foreign open
        // forward refuses the plan, like the live path, instead of
        // printing "would file" for a filing the live guard would
        // refuse.
        let http = FakeHttp::new().with_get(
            &forward_guard_search_url(),
            &format!(
                "<collection matches=\"1\">{}</collection>",
                forward_request_xml(
                    1365356,
                    "alice",
                    "home:scarabeus_iv",
                    "devel:languages:python"
                )
            ),
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        let err = filing.file_forward(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(err.context.contains("1365356"), "{}", err.context);
        assert!(err.context.contains("alice"), "{}", err.context);
        // The guard search ran; nothing was filed.
        assert_eq!(http.get_calls().len(), 1);
        assert!(http.post_calls().is_empty());
        assert!(dry.plan().is_empty());
    }

    #[test]
    fn file_forward_dry_run_without_credentials_skips_the_open_forward_check() {
        // Without credentials a dry-run cannot run the guard search:
        // the plan records the skip and still prints "would file".
        let http = FakeHttp::new().with_get(
            &warnings_search_url("devel:languages:python", "foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::new(&http);
        let dry = DryRun::default();
        let filing = SrFiling::new(&obs, &dry, ValidatorRegistry::new());
        assert_eq!(filing.file_forward(&payload()).unwrap(), None);
        assert!(http.post_calls().is_empty());
        assert!(
            dry.plan()
                .iter()
                .any(|line| line
                    .contains("open-forward check skipped: no OBS credentials in dry-run")),
            "plan: {:?}",
            dry.plan()
        );
    }

    #[test]
    fn refuse_foreign_open_forward_fails_closed_without_a_username() {
        // Token credentials carry no username, so any open forward
        // refuses: failing closed beats filing a duplicate the
        // server rejects.
        let http = FakeHttp::new().with_get(
            &forward_guard_search_url(),
            &format!(
                "<collection matches=\"1\">{}</collection>",
                forward_request_xml(
                    1365356,
                    "alice",
                    "home:scarabeus_iv",
                    "devel:languages:python"
                )
            ),
        );
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Bearer {
                token: "secret".to_string(),
            },
        )
        .unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        let err = filing.refuse_foreign_open_forward(&payload()).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(err.context.contains("1365356"), "{}", err.context);
    }

    #[test]
    fn refuse_foreign_open_forward_allows_an_own_open_forward() {
        // An own open forward is not refused: the filing below
        // supersedes it.
        let http = FakeHttp::new().with_get(
            &forward_guard_search_url(),
            &format!(
                "<collection matches=\"1\">{}</collection>",
                forward_request_xml(
                    1365357,
                    "scarabeus_iv",
                    "home:scarabeus_iv",
                    "devel:languages:python"
                )
            ),
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert!(filing.refuse_foreign_open_forward(&payload()).is_ok());
    }

    #[test]
    fn refuse_foreign_open_forward_allows_an_empty_search() {
        let http = FakeHttp::new().with_get(
            &forward_guard_search_url(),
            "<collection matches=\"0\"></collection>",
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert!(filing.refuse_foreign_open_forward(&payload()).is_ok());
    }

    #[test]
    fn refuse_foreign_open_forward_ignores_a_request_for_another_hop() {
        // The search cannot narrow by one action, so the guard
        // re-checks the hop per action: a request whose actions
        // spread the hop across two actions, or name another hop
        // outright, does not block the filing.
        let spread = "<request creator=\"alice\" id=\"1365358\"><action type=\"submit\"><source package=\"foo\" project=\"home:scarabeus_iv\" /><target package=\"foo\" project=\"devel:other\" /></action><action type=\"submit\"><source package=\"foo\" project=\"home:alice\" /><target package=\"foo\" project=\"devel:languages:python\" /></action><state name=\"new\" when=\"2026-11-30T00:00:00\" who=\"alice\" /></request>"
            .to_string();
        let other = forward_request_xml(1365359, "alice", "home:alice", "devel:languages:python");
        let http = FakeHttp::new().with_get(
            &forward_guard_search_url(),
            &format!("<collection matches=\"2\">{spread}{other}</collection>"),
        );
        let obs = ObsClient::with_credentials(&http, basic_credentials()).unwrap();
        let dry = DryRun::new(false);
        let registry = ValidatorRegistry::new();
        let filing = SrFiling::new(&obs, &dry, registry);
        assert!(filing.refuse_foreign_open_forward(&payload()).is_ok());
    }
}
