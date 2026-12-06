//! The `.changes` target: where the target snapshot comes from.
//!
//! The target names the baseline a `.changes` comparison runs
//! against: an OBS project/package, a git ref in the checkout, or a
//! directory holding the target's files. The resolver in this module
//! derives that baseline from context when the caller names none
//! explicitly; `validate` takes the resolved target as arguments.

use crate::error::{ErrorKind, GeectlError};
use std::path::PathBuf;

/// Where the target snapshot comes from: an OBS project/package,
/// a git ref in the checkout, or a directory holding the target's
/// files. Exactly one source; the three spell the same comparison
/// against three baselines, named by `--target-project` /
/// `--target-package`, `--target-git-ref` and `--target-dir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Obs((String, String)),
    GitRef(String),
    Dir(PathBuf),
}

/// Validate the explicit target flags: exactly one source, or none.
/// `--target-project` and `--target-package` go together; the three
/// sources refuse each other.
pub fn resolve_target(
    target_project: Option<String>,
    target_package: Option<String>,
    target_git_ref: Option<String>,
    target_dir: Option<PathBuf>,
) -> Result<Option<Target>, GeectlError> {
    match (target_project, target_package, target_git_ref, target_dir) {
        (Some(project), Some(package), None, None) => {
            Ok(Some(Target::Obs((project, package))))
        }
        (None, None, Some(git_ref), None) => Ok(Some(Target::GitRef(git_ref))),
        (None, None, None, Some(dir)) => Ok(Some(Target::Dir(dir))),
        (None, None, None, None) => Ok(None),
        (Some(_), None, None, None) | (None, Some(_), None, None) => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "--target-project and --target-package go together: pass both or neither",
        )),
        _ => Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "--target-project/--target-package, --target-git-ref and --target-dir are three ways to name the target: pass exactly one",
        )),
    }
}
