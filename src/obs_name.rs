/// True when `project` is a home project: a user's own namespace
/// (`home:<user>`, including branch subprojects like
/// `home:<user>:branches:<project>`). Cleanup applies to home
/// projects only: a submit from anywhere else must opt out, or the
/// accept would delete a package that must keep existing.
/// A top-level `branches:` project is not a home project — it is no
/// user's namespace — so cleanup from one is refused too.
pub fn is_home_project(project: &str) -> bool {
    project.starts_with("home:")
}

/// True when `project` is a maintained product by name: a released
/// product (`*:Update`, e.g. `openSUSE:Leap:15.6:Update`) or a
/// maintenance project (`openSUSE:Maintenance`, or an incident
/// project `openSUSE:Maintenance:<id>`). This is only the name
/// pre-filter for the maintained-product guard
/// (`refuse_maintained_product_target`): a name it matches is
/// refused without a server read, but a maintained product whose
/// name matches none of these shapes is still refused — the
/// guard consults the server's maintenance attribute for any
/// other name. A `home:` branch project is never a maintained
/// product, even when its name carries the maintenance branch
/// infix.
pub fn is_maintained_product(project: &str) -> bool {
    // A `home:` project is a user's own namespace, never a released
    // product — including a `home:` branch of an `:Update` project
    // (the server default branch target).
    if is_home_project(project) {
        return false;
    }
    project.ends_with(":Update")
        || project == "openSUSE:Maintenance"
        || project.starts_with("openSUSE:Maintenance:")
}

/// True when `project` is a maintenance incident project:
/// `openSUSE:Maintenance:<id>` with a numeric id, a single
/// segment. The bare `openSUSE:Maintenance` project is the
/// maintenance project's own namespace, not an incident, and a
/// trailing colon with nothing after it, a non-numeric
/// remainder, or anything after the number names no incident
/// either — the incident scope is one numeric segment, like
/// the PTF check.
pub fn is_maintenance_incident(project: &str) -> bool {
    project
        .strip_prefix("openSUSE:Maintenance:")
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
}

/// True when `project` is a PTF project: `PTF:<bug>` where
/// `<bug>` is the Bugzilla number, all digits, non-empty.
/// The PTF namespace holds one project per bug; a trailing
/// colon with nothing after it, a non-numeric remainder, or
/// anything after the number names no PTF project. PTFs use
/// patchinfo too, so the patchinfo leaves apply to PTF
/// projects as well as to incident projects.
pub fn is_ptf_project(project: &str) -> bool {
    project
        .strip_prefix("PTF:")
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
}

/// True when `project` is in scope for the patchinfo leaves:
/// a maintenance incident project or a PTF project.
pub fn is_patchinfo_project(project: &str) -> bool {
    is_maintenance_incident(project) || is_ptf_project(project)
}

/// True when `project` could be the devel project of a Factory
/// package: any project except the ones that can never be a devel
/// — a home project, a branch project, a staging project, or a
/// release or maintenance project (`openSUSE:Leap:*`,
/// `openSUSE:Backports:*`, `openSUSE:Tumbleweed` and its
/// subprojects, `SUSE:SLE-*` product projects with or without
/// `:Update`, `PTF:*`, `OBS_Maintained:*`, and the maintained
/// shapes [`is_maintained_product`] names). Strict membership in
/// the set of real devel projects is a server fact this shape
/// does not claim. The Factory-record check only
/// runs for plausible devel targets: for any other target the
/// Factory record cannot name it, so refusing on the record
/// would name a change-devel command that records a non-devel
/// project as the devel and corrupts the devel record.
pub fn is_plausible_devel_target(project: &str) -> bool {
    !is_home_project(project)
        && !project.starts_with("branches:")
        && !project.starts_with("openSUSE:Factory:Staging:")
        && project != "openSUSE:Factory:Staging"
        && !project.starts_with("openSUSE:Leap:")
        && !project.starts_with("openSUSE:Backports:")
        && project != "openSUSE:Tumbleweed"
        && !project.starts_with("openSUSE:Tumbleweed:")
        && !project.starts_with("SUSE:SLE-")
        && !project.starts_with("PTF:")
        && !project.starts_with("OBS_Maintained:")
        && !is_maintained_product(project)
}

/// True when `name` is a valid OBS package or project name
/// (`[A-Za-z0-9_.+-:]`, and not `.` or `..`). Anything else is
/// rejected rather than quoted into a URL or an XPath literal, where
/// a `/`, `?`, or quote would rewrite the request — and so would a
/// dot-segment, which a front end normalizes away even when
/// percent-encoded.
pub fn valid_obs_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | ':'))
}

/// True when `name` is an OBS login name, against the server's
/// format: 2-100 characters, from `[A-Za-z0-9_ space $ ^ -. # * +
/// & ' "]`, with at least one non-space character: a
/// whitespace-only login is never a real login, so it fails up
/// front instead of reaching a write. The one rule every OBS
/// person name follows — the
/// forward check, the meta leaves, the person read — so a login
/// the server accepts is never refused by a narrower local shape:
/// `_alice`, `a+b` and `.alice` are server-valid, while a
/// single-character login is not. A login is not a package or
/// project name, and not a git owner or ref: those keep their own
/// shapes and never share this one.
pub fn valid_obs_login(name: &str) -> bool {
    let len = name.chars().count();
    (2..=100).contains(&len)
        && name.chars().any(|c| c != ' ')
        && name.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || c == '_'
                || matches!(
                    c,
                    ' ' | '$' | '^' | '-' | '.' | '#' | '*' | '+' | '&' | '\'' | '"'
                )
        })
}
/// True when `title` is a valid OBS group title, against the
/// server's format: 2-100 characters from `[A-Za-z0-9_.-]`. A
/// group title is not a package or project name (no `+` or `:`,
/// a length bound) and not a login: the group route validates
/// against this rule, so a title the server refuses fails up
/// front instead of reaching a write. Role names in meta keep
/// the wider OBS name shape: a meta document is read back as
/// the server holds it.
pub fn valid_obs_group_title(title: &str) -> bool {
    let len = title.chars().count();
    // A dot-segment title would rewrite the group route itself
    // when a front end normalizes the route, so it refuses
    // even though the server format admits it.
    title != ".."
        && (2..=100).contains(&len)
        && title
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Whether a role name belongs to a person or a group: a person
/// is an OBS login, against the server's format; a group keeps
/// the OBS name shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleKind {
    Person,
    Group,
}

/// True when `name` is a valid role name of the given kind. The
/// one place the person/group split lives: every caller routes
/// through here, so a typo in a `person`/`group` literal at one
/// call site can never silently send a person through the group
/// rule.
pub fn valid_role_name(kind: RoleKind, name: &str) -> bool {
    match kind {
        RoleKind::Person => valid_obs_login(name),
        RoleKind::Group => valid_obs_name(name),
    }
}

/// The spelling key devel-of.sh compares package names by:
/// lowercase, a `python3`/`python3XX` flavour prefix read as
/// `python`, runs of `-`, `_` and `.` collapsed to one `-`.
pub(crate) fn spelling_key(name: &str) -> String {
    let lower = name.to_lowercase();
    let stripped = strip_python3_prefix(&lower);
    let mut out = String::with_capacity(stripped.len());
    let mut last_sep = false;
    for c in stripped.chars() {
        if matches!(c, '-' | '_' | '.') {
            if !last_sep {
                out.push('-');
            }
            last_sep = true;
        } else {
            last_sep = false;
            out.push(c);
        }
    }
    out
}

/// `^python3(?:\.?\d+)?(?=[-_.])` read as `python`: the prefix
/// strips only when a separator follows the version digits, so
/// `python3foo` keeps its name.
fn strip_python3_prefix(lower: &str) -> String {
    let Some(rest) = lower.strip_prefix("python3") else {
        return lower.to_string();
    };
    let bytes = rest.as_bytes();
    let mut idx = 0;
    if bytes.first() == Some(&b'.') {
        idx = 1;
    }
    idx += rest[idx..]
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    match bytes.get(idx) {
        Some(b'-') | Some(b'_') | Some(b'.') => format!("python{}", &rest[idx..]),
        // No separator after the version digits, but the rest
        // opens with '.': the shell regex backtracks so the '.'
        // itself is the lookahead separator, and only `python3`
        // is replaced — `python3.foo` reads as `python.foo`.
        _ if rest.starts_with('.') => format!("python{rest}"),
        _ => lower.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_obs_name_accepts_and_rejects() {
        assert!(valid_obs_name("python3-requests"));
        assert!(valid_obs_name("foo:bar"));
        assert!(valid_obs_name("gcc-c++"));
        assert!(!valid_obs_name(""));
        assert!(!valid_obs_name("foo/bar"));
        assert!(!valid_obs_name("foo?x=1"));
        assert!(!valid_obs_name("foo' or '1'='1"));
        // Dot-segments: a front end normalizing `/source/prj/.` to
        // `/source/prj/` would aim a package operation at the project.
        assert!(!valid_obs_name("."));
        assert!(!valid_obs_name(".."));
        assert!(valid_obs_name("..."));
        assert!(valid_obs_name("15.6"));
    }

    #[test]
    fn valid_obs_login_accepts_server_logins() {
        // The forward-check cases: server-valid, refused by the old
        // narrower shapes.
        assert!(valid_obs_login("_alice"));
        assert!(valid_obs_login("a+b"));
        assert!(valid_obs_login(".alice"));
        assert!(valid_obs_login("Admin"));
        assert!(valid_obs_login("ab"));
        assert!(valid_obs_login("a b"));
        assert!(valid_obs_login("a$b^c-d.e#f*g+h&i'j\"k"));
        assert!(valid_obs_login(&"a".repeat(100)));
        // Too short, empty, or carrying a separator no login holds.
        assert!(!valid_obs_login("a"));
        assert!(!valid_obs_login(""));
        // Whitespace-only is never a login.
        assert!(!valid_obs_login("  "));
        assert!(!valid_obs_login("   "));
        assert!(!valid_obs_login("a/b"));
        assert!(!valid_obs_login("a?b"));
        assert!(!valid_obs_login("a:b"));
        assert!(!valid_obs_login(&"a".repeat(101)));
    }

    #[test]
    fn valid_obs_group_title_follows_the_server_rule() {
        assert!(valid_obs_group_title("factory-maintainers"));
        assert!(valid_obs_group_title("ab"));
        assert!(valid_obs_group_title("a_b.c-d"));
        assert!(valid_obs_group_title(&"a".repeat(100)));
        // Too short, too long, or carrying a character the server
        // title format refuses (a package name may carry both).
        assert!(!valid_obs_group_title("a"));
        assert!(!valid_obs_group_title(""));
        assert!(!valid_obs_group_title(&"a".repeat(101)));
        assert!(!valid_obs_group_title("a+b"));
        assert!(!valid_obs_group_title("foo:bar"));
        assert!(!valid_obs_group_title("a/b"));
        assert!(!valid_obs_group_title("a b"));
        assert!(!valid_obs_group_title(".."));
        assert!(valid_obs_group_title("..."));
    }

    #[test]
    fn valid_role_name_splits_persons_and_groups() {
        // The split lives here once: a person follows the login
        // rule, a group the OBS name shape.
        assert!(valid_role_name(RoleKind::Person, "a b"));
        assert!(valid_role_name(RoleKind::Person, "_alice"));
        assert!(!valid_role_name(RoleKind::Person, "a"));
        assert!(!valid_role_name(RoleKind::Person, "a/b"));
        assert!(valid_role_name(RoleKind::Group, "a"));
        assert!(valid_role_name(RoleKind::Group, "editors"));
        assert!(!valid_role_name(RoleKind::Group, "a b"));
        assert!(!valid_role_name(RoleKind::Group, "a/b"));
    }

    #[test]
    fn is_home_project_matches_home_namespaces_only() {
        for project in [
            "home:alice",
            "home:alice:branches:foo",
            "home:alice:branches:openSUSE:Factory",
            "home:alice:Update",
        ] {
            assert!(is_home_project(project), "{project} is a home project");
        }
        for project in [
            "devel:tools",
            "openSUSE:Factory",
            "branches:openSUSE:Factory",
            "home",
            "homealice",
        ] {
            assert!(!is_home_project(project), "{project} is not a home project");
        }
    }

    #[test]
    fn is_plausible_devel_target_matches_devel_projects_only() {
        for project in [
            "devel:languages:python",
            "devel:tools",
            "GNOME:Factory",
            "multimedia:libs",
            "openSUSE:Factory",
        ] {
            assert!(
                is_plausible_devel_target(project),
                "{project} is a plausible devel target"
            );
        }
        for project in [
            "home:alice",
            "home:alice:branches:openSUSE:Factory",
            "branches:openSUSE:Factory",
            "openSUSE:Factory:Staging:A",
            "openSUSE:Factory:Staging",
            "openSUSE:Leap:15.6",
            "openSUSE:Leap:15.6:Update",
            "openSUSE:Backports:SLE-15-SP7",
            "openSUSE:Backports:SLE-15-SP7:Update",
            "openSUSE:Maintenance",
            "openSUSE:Maintenance:1234",
            "SUSE:SLE-15-SP6:Update",
            "openSUSE:Tumbleweed",
            "openSUSE:Tumbleweed:Staging:A",
            "PTF:12345",
            "PTF:foo",
            "OBS_Maintained:foo",
            "SUSE:SLE-15-SP6",
            "SUSE:SLE-15-SP6:GA",
        ] {
            assert!(
                !is_plausible_devel_target(project),
                "{project} is not a plausible devel target"
            );
        }
    }

    #[test]
    fn is_maintained_product_matches_update_and_maintenance_projects() {
        for project in [
            "openSUSE:Leap:15.6:Update",
            "openSUSE:Backports:SLE-15-SP7:Update",
            "SUSE:SLE-15-SP6:Update",
            "openSUSE:Maintenance",
            "openSUSE:Maintenance:1234",
        ] {
            assert!(
                is_maintained_product(project),
                "{project} is a maintained product"
            );
        }
        for project in [
            "home:alice",
            "home:alice:Update",
            "home:alice:branches:openSUSE:Leap:15.6:Update",
            "home:alice:branches:OBS_Maintained:foo",
            "home:alice:branches:openSUSE:Maintenance",
            "home:alice:branches:openSUSE:Maintenance:1234",
            "openSUSE:Factory",
            "openSUSE:Leap:15.6",
            "openSUSE:MaintenanceFoo",
            // openSUSE:MaintenanceIncidents is not a project on the
            // openSUSE instance (the public API answers unknown_project);
            // incident sources land in openSUSE:Maintenance:<id>, which
            // the pattern covers.
            "openSUSE:MaintenanceIncidents",
            "Update",
        ] {
            assert!(
                !is_maintained_product(project),
                "{project} is not a maintained product"
            );
        }
    }

    #[test]
    fn is_ptf_project_matches_only_ptf_projects() {
        for project in ["PTF:284686", "PTF:1"] {
            assert!(is_ptf_project(project), "{project} is a PTF project");
        }
        for project in [
            "PTF:",
            "PTF:abc",
            "PTF:12a",
            "PTF:284686:foo",
            "PTF",
            "openSUSE:Maintenance:1234",
            "home:alice:branches:PTF:284686",
        ] {
            assert!(!is_ptf_project(project), "{project} is not a PTF project");
        }
    }

    #[test]
    fn is_patchinfo_project_matches_incident_and_ptf_projects() {
        for project in ["openSUSE:Maintenance:1234", "PTF:284686"] {
            assert!(
                is_patchinfo_project(project),
                "{project} is in scope for the patchinfo leaves"
            );
        }
        for project in [
            "openSUSE:Maintenance",
            "openSUSE:Maintenance:",
            "openSUSE:Maintenance:1234:foo",
            "openSUSE:Maintenance:abc",
            "PTF:",
            "PTF:abc",
            "openSUSE:Leap:15.6:Update",
            "openSUSE:Factory",
            "home:alice",
        ] {
            assert!(
                !is_patchinfo_project(project),
                "{project} is out of scope for the patchinfo leaves"
            );
        }
    }

    #[test]
    fn is_maintenance_incident_matches_only_incident_projects() {
        for project in ["openSUSE:Maintenance:1234", "openSUSE:Maintenance:1"] {
            assert!(
                is_maintenance_incident(project),
                "{project} is a maintenance incident project"
            );
        }
        for project in [
            "openSUSE:Maintenance",
            "openSUSE:Maintenance:",
            "openSUSE:Maintenance:1234:foo",
            "openSUSE:Maintenance:abc",
            "openSUSE:Maintenance:geectl-123-456",
            "openSUSE:Leap:15.6:Update",
            "openSUSE:MaintenanceFoo",
            "home:alice:branches:openSUSE:Maintenance:1234",
            "openSUSE:Factory",
        ] {
            assert!(
                !is_maintenance_incident(project),
                "{project} is not a maintenance incident project"
            );
        }
    }

    #[test]
    fn spelling_key_collapses_flavours_and_separators() {
        assert_eq!(spelling_key("python-Authlib"), "python-authlib");
        assert_eq!(spelling_key("python3-authlib"), "python-authlib");
        assert_eq!(spelling_key("python310-foo"), "python-foo");
        assert_eq!(spelling_key("python3.11-foo"), "python-foo");
        assert_eq!(spelling_key("python3foo"), "python3foo");
        // No separator after the prefix or its version digits: the
        // name is kept whole, digits included.
        assert_eq!(spelling_key("python3"), "python3");
        assert_eq!(spelling_key("python310"), "python310");
        assert_eq!(spelling_key("python311"), "python311");
        assert_eq!(spelling_key("python3.foo"), "python-foo");
        assert_eq!(spelling_key("python3.11foo"), "python-11foo");
        assert_eq!(spelling_key("python311foo"), "python311foo");
        assert_eq!(spelling_key("foo_bar.baz"), "foo-bar-baz");
        assert_eq!(spelling_key("FOO--BAR"), "foo-bar");
    }
}
