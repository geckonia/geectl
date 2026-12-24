//! Files in a package directory that need no `Source:`/`Patch:` line.
//!
//! The exemption set is shared by changelog validation's
//! files-referenced-in-spec rule and by `check source-files`: one set, one
//! place, so the two checks cannot drift apart again. It is the union of
//! the server source validator's skip list
//! (`obs-service-source_validator`, `20-files-present-and-referenced`)
//! and geectl's established exemptions. Where the union is wider than
//! the server validator — `baselibs.conf`, `*rpmlintrc`, and the
//! special build scripts (`config-dist.sh`, `get_version_number.sh`,
//! `get_release_number.sh`, `check-build.sh`) are reviewed by the
//! script when unmentioned, not skipped, and `*.keyring` has no skip
//! entry there — the wider exemption is kept so `check source-files`
//! does not refuse build-side state no spec ever names. A
//! `Version: AUTO` package carries `get_version_number.sh` by
//! requirement, so exempting it is what lets such a package pass.

use crate::text::has_suffix_ci;

/// Whether a file in a package directory needs no `Source:`/`Patch:`
/// line: the exempt set the module doc lists. Everything else
/// unreferenced is a stray file. The `.spec`/`.changes` suffixes
/// match case-insensitively, like the reads that decode them: a
/// `FOO.SPEC` is a spec file, not a stray one.
pub fn needs_no_source_line(file: &str) -> bool {
    has_suffix_ci(file, ".spec")
        || has_suffix_ci(file, ".changes")
        || file.starts_with('_')
        || file.starts_with('.')
        || has_suffix_ci(file, ".spec.in")
        || has_suffix_ci(file, ".changes.in")
        || file.ends_with(".obscpio")
        || file.ends_with(".obsinfo")
        || file.ends_with(".dsc")
        || file.ends_with(".orig")
        || file.ends_with('~')
        || file.ends_with(".lsm")
        || file.ends_with(".test")
        || file == "PKGBUILD"
        || file == "appimage.yml"
        || file == "AGENTS.md"
        || file == "baselibs.conf"
        || file == "config-dist.sh"
        || file == "get_version_number.sh"
        || file == "get_release_number.sh"
        || file == "check-build.sh"
        || file == "pre_checkin.sh"
        || file == "Makefile"
        || file == "README.autobuild"
        || file == "bigpack"
        || file == "prepare-build.sh"
        || file == "minmem"
        || file == "needed_space_in_mb"
        || file == "newestfile"
        || file == "ready"
        || file == "MD5SUMS"
        || file == "MD5SUMS.meta"
        || file.ends_with(".keyring")
        || file.ends_with("rpmlintrc")
        || is_debian_packaging_file(file)
}

/// The `debian.*` names the source validator skips, as a blanket
/// prefix: the script skips `debian.*` as a blanket case pattern, and
/// the packaging-file kinds are open-ended, so enumerating them misses
/// real ones (`debian.foo.docs`, `debian.foo.examples`, ...).
fn is_debian_packaging_file(file: &str) -> bool {
    file.starts_with("debian.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_no_source_line_exempts_the_shared_set() {
        // The server source validator's skip list, geectl's established
        // exemptions, and the package itself.
        for exempt in [
            "foo.spec",
            "foo.changes",
            "_link",
            "_service",
            "_service:download_files:foo.tar.gz",
            "_constraints",
            "_multibuild",
            ".gitignore",
            ".osc",
            "baselibs.conf",
            "config-dist.sh",
            "get_version_number.sh",
            "get_release_number.sh",
            "check-build.sh",
            "pre_checkin.sh",
            "foo.keyring",
            "foo-rpmlintrc",
            "rpmlintrc",
            "foo.rpmlintrc",
            "build.specials.obscpio",
            "foo-1.0.obscpio",
            "node_modules.obscpio",
            "foo.obsinfo",
            "openmoji.obsinfo",
            "node_modules.obsinfo",
            "gcc.spec.in",
            "foo.changes.in",
            "foo.dsc",
            "foo.orig",
            "backup~",
            "foo.lsm",
            "foo.test",
            "PKGBUILD",
            "appimage.yml",
            "AGENTS.md",
            "Makefile",
            "README.autobuild",
            "bigpack",
            "prepare-build.sh",
            "minmem",
            "needed_space_in_mb",
            "newestfile",
            "ready",
            "MD5SUMS",
            "MD5SUMS.meta",
            "debian.changelog",
            "debian.compat",
            "debian.control",
            "debian.copyright",
            "debian.manpages",
            "debian.postinst",
            "debian.postrm",
            "debian.preinst",
            "debian.prerm",
            "debian.rules",
            "debian.series",
            "debian.tar.gz",
            "debian.triggers",
            "debian.format",
            "debian.foo.default",
            "debian.foo.dirs",
            "debian.foo.files",
            "debian.foo.init",
            "debian.foo.install",
            "debian.foo.logrotate",
            "debian.foo.manpages",
            "debian.foo.postinst",
            "debian.foo.postrm",
            "debian.foo.preinst",
            "debian.foo.prerm",
            "debian.foo.lintian-overrides",
            "debian.foo",
            "debian.foo.bar",
            "debian.foo.docs",
            "debian.foo.examples",
            "debian.foo.links",
            "debian.foo.maintscript",
        ] {
            assert!(needs_no_source_line(exempt), "{exempt}");
        }
        for needed in ["foo-2.0.tar.gz", "fix-crash.patch", "stray.txt", "README"] {
            assert!(!needs_no_source_line(needed), "{needed}");
        }
    }
}
