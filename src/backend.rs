//! The shared `obs` / `gitea` backend: the one spelling table
//! for every `--backend` parse and every backend `as_str`, the
//! arm enum the unscoped searches plan over, and the unknown-value
//! error for a parsed flag value. This is the library layer — the
//! CLI builders in [`crate::cli_arms`] re-export it — so the
//! library families (`PullRequestBackend`, `PersonBackend`,
//! `MembershipKind`) can share the spelling without importing the
//! CLI layer.

use crate::auth::OBS_CREDENTIALS_HINT;
use crate::error::{ErrorKind, GeectlError};
use crate::person::PersonBackend;
use crate::pull_request::PullRequestBackend;

/// One arm of an unscoped search, for the shared skipped-arm
/// reason table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arm {
    /// OBS.
    Obs,
    /// Gitea.
    Gitea,
}

impl Arm {
    /// The lowercase spelling of this arm, as it appears in
    /// `--backend` filters: the one spelling table for the
    /// `obs` / `gitea` backends, read by the per-family
    /// `as_str` methods.
    pub fn as_str(&self) -> &'static str {
        match self {
            Arm::Obs => "obs",
            Arm::Gitea => "gitea",
        }
    }

    /// Why an unscoped search skipped this arm, for the payload
    /// and the text note: the arm had no credentials configured.
    pub fn skipped_reason(&self) -> String {
        match self {
            Arm::Obs => {
                format!("no OBS credentials configured {OBS_CREDENTIALS_HINT}")
            }
            Arm::Gitea => {
                "no Gitea token configured (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE)"
                    .to_string()
            }
        }
    }
}

impl From<PullRequestBackend> for Arm {
    fn from(backend: PullRequestBackend) -> Self {
        match backend {
            PullRequestBackend::Obs => Arm::Obs,
            PullRequestBackend::Gitea => Arm::Gitea,
        }
    }
}

impl From<PersonBackend> for Arm {
    fn from(backend: PersonBackend) -> Self {
        match backend {
            PersonBackend::Obs => Arm::Obs,
            PersonBackend::Gitea => Arm::Gitea,
        }
    }
}

impl From<Arm> for PullRequestBackend {
    fn from(arm: Arm) -> Self {
        match arm {
            Arm::Obs => PullRequestBackend::Obs,
            Arm::Gitea => PullRequestBackend::Gitea,
        }
    }
}

impl From<Arm> for PersonBackend {
    fn from(arm: Arm) -> Self {
        match arm {
            Arm::Obs => PersonBackend::Obs,
            Arm::Gitea => PersonBackend::Gitea,
        }
    }
}

/// The unknown-value error for a parsed flag value: one shape
/// for every `--backend` / `--kind` parse — what was being
/// parsed, and the value.
pub fn unknown_value(what: &str, input: &str) -> GeectlError {
    GeectlError::new(
        ErrorKind::InvalidInput,
        format!("unknown {what}: {input:?}"),
    )
}

/// Parse the lowercase backend spelling (`obs`, `gitea`) for the
/// named operation: one spelling table. `what` names the backend
/// being parsed for — `pull-request backend`, `person-search
/// backend`, `maintenance backend` — so the refusal names what
/// was being parsed.
pub fn parse_backend(input: &str, what: &str) -> Result<Arm, GeectlError> {
    match input {
        "obs" => Ok(Arm::Obs),
        "gitea" => Ok(Arm::Gitea),
        _ => Err(unknown_value(what, input)),
    }
}
