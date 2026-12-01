/// True when `project` is a home project: a user's own namespace
/// (`home:<user>`, including branch subprojects like
/// `home:<user>:branches:<project>`). Cleanup applies to home
/// projects only: a submit from anywhere else must opt out, or the
/// accept would delete a package that must keep existing (see #737).
/// A top-level `branches:` project is not a home project — it is no
/// user's namespace — so cleanup from one is refused too.
pub fn is_home_project(project: &str) -> bool {
    project.starts_with("home:")
}

/// True when `project` is a maintained product: a released
/// product (`*:Update`, e.g. `openSUSE:Leap:15.6:Update`) or a
/// maintenance project (`openSUSE:Maintenance`, or an incident
/// project `openSUSE:Maintenance:<id>`). A write into such a
/// project would land in a released product, or bypass the
/// maintenance incident process, so the write leaves refuse
/// it — the route is `maintenance maintenance-branch` plus a
/// maintenance incident request. A `home:` branch project is
/// never a maintained product, even when its name carries the
/// maintenance branch infix.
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
}
