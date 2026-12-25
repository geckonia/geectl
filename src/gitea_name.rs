//! Gitea name shapes, in a neutral module: the Gitea client and
//! the OBS payload validation both judge Gitea names (the
//! forwarded-description check recognises the Gitea forwarding
//! line), and neither side imports the other to do it — the OBS
//! tree names no `crate::gitea` outside tests, a boundary the
//! `obs_has_no_gitea_import_outside_tests` guard enforces.

/// A Gitea owner, repo, organization, or fork name: non-empty,
/// ASCII alphanumerics plus `-_.`, never `.` or `..`. The server
/// validates the rest; this refuses only what is never a name.
/// The scmsync read path has its own owner rule
/// ([`valid_scmsync_owner_name`]) — an OBS project name carries
/// `:` — so this refuses a colon everywhere else.
pub(crate) fn valid_gitea_name(name: &str) -> bool {
    valid_name(name, false)
}

/// A Gitea owner name on the scmsync path: like
/// [`valid_gitea_name`], plus `:` — an OBS project name
/// (`devel:foo`) is the Gitea organization of a project-scmsync
/// repo on src.opensuse.org, so the colon is a name here. It is
/// legitimate only in the owner position on the scmsync read path
/// (`repo_get`, `branch_get`, `maintainership`, `raw_file`,
/// `repo_tree`, and the owner segment of `parse_scmsync_url`) and
/// in the owner position of a Gitea forwarding line;
/// Gitea usernames, repo names, and every other call site keep
/// the strict rule, and the server validates the rest.
pub(crate) fn valid_scmsync_owner_name(name: &str) -> bool {
    valid_name(name, true)
}

/// The one name shape behind both predicates: `allow_colon` is
/// the scmsync owner rule's only widening.
fn valid_name(name: &str, allow_colon: bool) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') || (allow_colon && c == ':')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gitea_name_validation() {
        for valid in [
            "foo",
            "foo-bar",
            "foo_bar",
            "foo.bar",
            "a1",
            "UPSTREAM-1_x.y",
        ] {
            assert!(valid_gitea_name(valid), "{valid} should be valid");
        }
        for invalid in [
            "", ".", "..", "foo/bar", "foo bar", "foo@bar", "foo:bar", "foo?bar",
        ] {
            assert!(!valid_gitea_name(invalid), "{invalid} should be invalid");
        }
    }

    #[test]
    fn scmsync_owner_name_validation() {
        // An OBS project name is the Gitea organization of a
        // project-scmsync repo, so the colon is a name here — and
        // nowhere else: the strict rule still refuses it.
        for valid in [
            "devel:foo",
            "devel:languages:perl",
            "openSUSE:Factory",
            "pool",
            "foo:bar",
        ] {
            assert!(valid_scmsync_owner_name(valid), "{valid} should be valid");
        }
        assert!(!valid_gitea_name("devel:foo"));
        for invalid in ["", ".", "..", "foo/bar", "foo bar", "foo@bar", "foo?bar"] {
            assert!(
                !valid_scmsync_owner_name(invalid),
                "{invalid} should be invalid"
            );
        }
    }
}
