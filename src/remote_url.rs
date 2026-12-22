//! One parser for git remote URLs, on top of the libraries that
//! already parse them: `gix-url` for the git transports (scp-like,
//! `ssh://`, `git://`, `http(s)://`, `ext::`, file paths) and the
//! `url` crate for `http(s)://` URLs, whose WHATWG parsing
//! normalizes scheme, host, port, and dot segments.
//!
//! The hand-rolled parsers this replaces each reimplemented one
//! slice of this — the scp split, the bracketed-IPv6 host, the
//! default-port fold — and each new edge case (a bracket in a path,
//! a `::` transport, an escape spelling) drew another CR round.
//! The libraries own the parsing now; the callers in this module
//! only apply geectl's own rules on top of the parsed parts:
//! which schemes name a forge, which shapes are local paths, and
//! the `ssh://host` key format.
//!
//! Two gaps the libraries do not cover, kept here and covered by
//! tests:
//! * `gix-url` cannot parse an scp-like remote whose host is a
//!   bracketed IPv6 literal with a user (`git@[::1]:owner/repo`);
//!   the input is rewritten to its `ssh://` form first. The
//!   rewrite only moves the brackets — the classification still
//!   comes from the library. A bracket that does not open the host
//!   immediately after the user separator is a malformed authority
//!   and the remote is rejected, not rewritten to a different host.
//!   A slash before the user separator (dir/git@[::1]:...) is a
//!   path, not an authority, so the rewrite is skipped and the
//!   library reads the input as a local path. On Windows a
//!   backslash counts as that separator too
//!   (dir\git@[::1]:...); on Unix it is a filename character.
//! * A one-letter host with a backslash path (`C:\repo`) is a
//!   Windows drive path, not an scp-like remote with a one-letter
//!   host; `gix-url` parses it as the latter, so it is rejected
//!   before parsing.
//!
//! What stays hand-rolled, deliberately: the git-urlmatch
//! comparison (`token_url_covers_origin` and its escape/dot
//! normalization) implements git's own matching semantics, and no
//! crate provides `git config --get-urlmatch`. Its inputs come
//! from this module; the comparison itself is git's rule, not
//! generic URL parsing.

/// The transport of a parsed remote URL: the three forge
/// transports geectl speaks, anything else that names a helper
/// program, and local paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemoteScheme {
    /// `ssh://`, `git+ssh://`, `ssh+git://`, or scp-like.
    Ssh,
    /// Plain `http://`.
    Http,
    /// `https://`.
    Https,
    /// Any other transport: `ext::`, a `<helper>::` remote, a
    /// `git://` URL, or an unknown `scheme://` URL. Not a forge
    /// remote geectl speaks.
    Other,
    /// A local path or a `file://` URL: no host, no network.
    Local,
}

/// The parsed parts of a git remote URL: the transport, the host
/// (lowercased, brackets stripped from an IPv6 literal), the
/// explicit port when the URL carries one, and the path — for a
/// scheme URL the path as written (leading `/`, escapes kept,
/// dot segments resolved by the `url` crate); for an scp-like
/// remote the path after the `:` as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedRemote {
    pub scheme: RemoteScheme,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub path: String,
}

/// Parse a git remote URL into its parts: `None` only when
/// neither library parses the input (and for the explicit
/// Windows drive-path rejection); a local path yields `Some` with
/// scheme `Local`, not `None`. The scheme decides which library parses it:
/// `http(s)://` (and the `ssh://` aliases) go through the `url`
/// crate, whose path keeps `%XX` escapes intact for the segment
/// split; scp-like remotes go through `gix-url`, which is the
/// library that parses them. Dispatch is on the LEADING separator
/// only: a `://` is the scheme's only when it appears before any
/// `/`, `?`, or `#` — the same boundary the sanitizers use. A
/// `://` in the path, query, or fragment (`git@host:owner/repo?x=://abc`,
/// a local path carrying one) is not the scheme's, so the input
/// goes to the scp-like branch, which is what gix-url parses. The
/// exception is a leading known-scheme token with no `//`
/// (`https:example.org/...?x=://abc`): git rejects that spelling's
/// protocol, so it is rejected rather than read as an scp-like
/// remote with the scheme as its host (the F1 shape, OCR on the
/// libraries redo).
pub(crate) fn parse_remote_url(url: &str) -> Option<ParsedRemote> {
    match url.find("://") {
        Some(pos) if !url[..pos].contains(['/', '?', '#']) => parse_scheme_url(url),
        Some(_) => {
            if has_leading_known_scheme(url) {
                return None;
            }
            parse_scp_like(url)
        }
        None => parse_scp_like(url),
    }
}

/// Whether `url` starts with a known transport scheme token
/// followed by `:` — `https:example.org/...`, not `https://...`
/// (that spelling takes the scheme branch above). The tokens are
/// the transports the codebase names, plus the `ssh` aliases.
fn has_leading_known_scheme(url: &str) -> bool {
    let Some(colon) = url.find(':') else {
        return false;
    };
    matches!(
        url[..colon].to_ascii_lowercase().as_str(),
        "http" | "https" | "ssh" | "git" | "ftp" | "ftps" | "file" | "git+ssh" | "ssh+git"
    )
}

/// Whether `scheme` names an SSH transport (`ssh`, `git+ssh`,
/// `ssh+git`, case-insensitive): the shared alias list for the
/// parser and the base fetch. `parse_remote_url` uses it for its
/// scheme match, and
/// the working-copy base fetch uses `is_ssh_scheme_url` for its
/// gate and URL building — both need the scheme reading without
/// the authority validation the parser adds, so a malformed SSH
/// spelling errors in the caller's own authority check instead of
/// falling through to another transport (plusky CR on #1264).
pub(crate) fn is_ssh_scheme(scheme: &str) -> bool {
    scheme.eq_ignore_ascii_case("ssh")
        || scheme.eq_ignore_ascii_case("git+ssh")
        || scheme.eq_ignore_ascii_case("ssh+git")
}

/// Whether `url` is an SSH-transport spelling by its scheme
/// (`ssh://`, `git+ssh://`, `ssh+git://`, case-insensitive) —
/// the scheme reading only, without the authority validation
/// `parse_remote_url` adds. The `://` must delimit the scheme
/// (before any `/`, `?`, or `#`): a later `://` in the path or
/// query is not the scheme.
pub(crate) fn is_ssh_scheme_url(url: &str) -> bool {
    let Some(pos) = url.find("://") else {
        return false;
    };
    if url[..pos].contains(['/', '?', '#']) {
        return false;
    }
    is_ssh_scheme(&url[..pos])
}

fn parse_scheme_url(url: &str) -> Option<ParsedRemote> {
    // An empty authority names no host — and the `url` crate
    // accepts `https:///owner/repo` by reading `owner` as the host,
    // so the check has to happen here, on the raw input, before
    // parsing. A `file://` URL is the exception: its authority is
    // empty by construction and it names a local path.
    let (scheme_raw, after_scheme) = url.split_once("://")?;
    // The raw scheme must carry no C0 control character or space:
    // the `url` crate strips tab, newline, and carriage return
    // anywhere and trims leading/trailing C0 controls and spaces,
    // so ` https://host/...` would otherwise classify as Https
    // while the raw spelling names no https URL — the same
    // normalization gap as the authority check below. A scheme can
    // never legitimately contain such a byte, so any byte at or
    // below a space rejects the input.
    if scheme_raw.bytes().any(|b| b <= b' ') {
        return None;
    }
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() && !scheme_raw.eq_ignore_ascii_case("file") {
        return None;
    }
    // The raw authority must carry no character the `url` crate
    // normalizes away (see
    // `crate::url::raw_authority_has_ignored_characters`):
    // `https://git\thub.com/owner/repo` would otherwise read as
    // host github.com while the raw spelling names no such host.
    if crate::url::raw_authority_has_ignored_characters(authority) {
        return None;
    }
    // An empty port refuses: the `url` crate folds `https://host:/`
    // to the default port, but an empty port names no port — the
    // host key refused it, hiding behind a path, query, or fragment
    // the same way (the authority above already ends at those).
    // An encoded userinfo separator is NOT stripped here: `%40` is
    // data inside the host name for the transport guard (see
    // `is_loopback_url`: `http://user%40127.0.0.1/x` is not
    // loopback, plusky CR on #1255), so the host this parser
    // returns is the raw library host — credential hygiene for the
    // host key lives in `url_host`'s pre-strip, not here.
    if authority.ends_with(':') {
        return None;
    }
    let parsed = url::Url::parse(url).ok()?;
    // The raw scheme must be the scheme the `url` crate parsed:
    // the split above takes the FIRST `://`, which may sit in the
    // query or fragment (`https:example.org/owner/repo?x=://abc`
    // splits at the query's delimiter and checks `abc` as the
    // authority) while WHATWG parsing recovers the real scheme
    // (`https`, host `example.org`) — and git rejects that
    // spelling's protocol, so the two must agree.
    // Case-insensitive, so `HTTPS://` still classifies.
    if !scheme_raw.eq_ignore_ascii_case(parsed.scheme()) {
        return None;
    }
    let scheme = match parsed.scheme() {
        s if is_ssh_scheme(s) => RemoteScheme::Ssh,
        "http" => RemoteScheme::Http,
        "https" => RemoteScheme::Https,
        "file" => RemoteScheme::Local,
        _ => RemoteScheme::Other,
    };
    let host = match parsed.host() {
        Some(url::Host::Domain(domain)) => Some(domain.to_string()),
        Some(url::Host::Ipv4(addr)) => Some(addr.to_string()),
        Some(url::Host::Ipv6(addr)) => Some(addr.to_string()),
        None => None,
    };
    Some(ParsedRemote {
        scheme,
        host,
        port: parsed.port(),
        path: parsed.path().to_string(),
    })
}

/// Whether `url` has the Windows drive path shape (`C:\repo`):
/// a single letter, a `:`, and a backslash path. The shape alone
/// decides nothing — the caller applies it on Windows only. On
/// Unix the same spelling is an scp-like remote (git invokes SSH
/// for the one-letter host, and `gix-url` reads it as SSH there),
/// so it must parse; on Windows git treats it as a local path
/// and the parser refuses it there. Keeping the shape separate
/// from the platform gate pins it with tests on every platform.
fn windows_drive_path_shape(url: &str) -> bool {
    let mut chars = url.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic())
        && chars.next() == Some(':')
        && chars.next() == Some('\\')
}

/// Rewrite an scp-like remote with a bracketed-IPv6 host and a
/// user (`git@[::1]:owner/repo`) to its `ssh://` form, which
/// `gix-url` parses: the library rejects the scp-like spelling
/// (it splits the authority at the first `:` — inside the
/// brackets). Without a user (`[::1]:owner/repo`) the library
/// parses the scp-like spelling directly, so only the
/// `user@[...]` form is rewritten. The bracket must sit in the
/// AUTHORITY, before the first `:` that separates host from path:
/// a `[` in the path (`host:path@[::1]:owner/repo`) passes through
/// unchanged, and the `@` is the last one before the bracket, so an
/// `@` inside the username (`user@x@[::1]:...`) still rewrites.
/// `None` when the authority is malformed: a bracket that does not
/// open immediately after the user separator
/// (`git@other[::1]:owner/repo`) names a different host than the
/// rewrite would produce, so the remote is rejected rather than
/// rewritten to `ssh://git@[::1]/owner/repo` — and passing it
/// through is no better, the library reads it as host `other[`
/// with path `:1]:owner/repo`. A bracket the rewrite cannot close
/// (`git@[::1]extra:...`, unclosed `[`) is malformed the same way.
/// A slash before the user separator (dir/git@[::1]:owner/repo)
/// is a path, not an authority: the input passes through unchanged
/// and the library reads it as a local path. On Windows a backslash
/// before the separator counts the same way
/// (dir\git@[::1]:owner/repo); on Unix it does not, since a
/// backslash there is a filename character.
fn rewrite_bracketed_scp_host(url: &str) -> Option<String> {
    let Some(bracket_at) = url.find('[') else {
        return Some(url.to_string());
    };
    if url[..bracket_at].contains(':') {
        return Some(url.to_string());
    }
    let Some(at) = url[..bracket_at].rfind('@') else {
        return Some(url.to_string());
    };
    // A slash before the user separator means the `@` sits in a
    // path, not an authority: dir/git@[::1]:owner/repo is a local
    // path (git invokes local upload-pack for it, not SSH), and
    // rewriting it would invent an SSH host for it. On Windows a
    // backslash is a path separator too, so dir\git@[::1]:... is a
    // local path there as well; on Unix a backslash is a filename
    // character (a domain user, `DOMAIN\user@...`, is still an SSH
    // remote), so only the slash counts. Leave it for the library,
    // which reads a slash before the first `:` as local.
    if url[..at].contains('/') || (cfg!(windows) && url[..at].contains('\\')) {
        return Some(url.to_string());
    }
    // The bracket must open immediately after the user separator.
    if at + 1 != bracket_at {
        return None;
    }
    let bracketed = &url[bracket_at + 1..];
    let end = bracketed.find(']')?;
    let host = &bracketed[..end];
    let path = bracketed[end + 1..].strip_prefix(':')?;
    Some(format!("ssh://{}@[{}]/{}", &url[..at], host, path))
}

fn parse_scp_like(url: &str) -> Option<ParsedRemote> {
    if cfg!(windows) && windows_drive_path_shape(url) {
        return None;
    }
    let rewritten = rewrite_bracketed_scp_host(url)?;
    let was_rewritten = rewritten != url;
    let parsed = gix_url::parse(rewritten.as_bytes()).ok()?;
    // gix-url trims leading whitespace and C0 controls before the
    // host, so ` git@github.com:owner/repo` would otherwise read
    // as host github.com while the raw spelling — and git — treat
    // it as a local path. A host derived from a junk-prefixed input
    // is rejected; a local path is unaffected, its path is read
    // verbatim and names no host.
    if parsed.host_unbracketed().is_some() && url.bytes().next().is_some_and(|b| b <= b' ') {
        return None;
    }
    // Only Ssh and File are named: http(s):// spellings take
    // the scheme branch in parse_remote_url, and gix-url yields
    // Http/Https only for that spelling, so this branch never
    // yields them — a helper transport lands in Other.
    let scheme = match parsed.scheme {
        gix_url::Scheme::Ssh => RemoteScheme::Ssh,
        gix_url::Scheme::File => RemoteScheme::Local,
        _ => RemoteScheme::Other,
    };
    // The host is the raw library host: an encoded separator
    // (`user%40host:path`) stays encoded here, as in the scheme
    // branch — `%40` is data for the transport guard, and the
    // decode-aware strip belongs to the host-key caller, not to
    // this parser.
    let host = parsed.host_unbracketed().map(str::to_string);
    let mut path = parsed.path.to_string();
    if was_rewritten {
        // The rewrite added the `/` between the bracketed host and
        // the path; the scp-like path has none.
        path = path.strip_prefix('/').unwrap_or(&path).to_string();
    }
    Some(ParsedRemote {
        scheme,
        host,
        port: parsed.port,
        path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(url: &str) -> ParsedRemote {
        parse_remote_url(url).unwrap_or_else(|| panic!("{url} should parse"))
    }

    #[test]
    fn is_ssh_scheme_url_cases() {
        // The three SSH spellings, any case.
        assert!(is_ssh_scheme_url("ssh://git@host/owner/repo"));
        assert!(is_ssh_scheme_url("git+ssh://git@host/owner/repo"));
        assert!(is_ssh_scheme_url("ssh+git://git@host/owner/repo"));
        assert!(is_ssh_scheme_url("SSH://git@host/owner/repo"));
        assert!(is_ssh_scheme_url("GIT+SSH://git@host/owner/repo"));
        // A malformed SSH spelling still names SSH: the caller,
        // not the parser, decides what to do with it.
        assert!(is_ssh_scheme_url("ssh://git@::1/owner/repo"));
        assert!(is_ssh_scheme_url("ssh://git@host:abc/owner/repo"));
        // Anything else is not an SSH spelling.
        assert!(!is_ssh_scheme_url("https://host/owner/repo"));
        assert!(!is_ssh_scheme_url("git://host/owner/repo"));
        assert!(!is_ssh_scheme_url("git@host:owner/repo"));
        assert!(!is_ssh_scheme_url("/srv/repo.git"));
        assert!(!is_ssh_scheme_url("ssh:foo"));
        // A `://` in the path or query is not the scheme.
        assert!(!is_ssh_scheme_url("host/path/ssh://git@evil/x"));
        assert!(!is_ssh_scheme_url("host/path?x=ssh://git@evil/x"));
    }

    #[test]
    fn scp_like_parses_through_gix_url() {
        assert_eq!(
            parsed("git@host:owner/repo"),
            ParsedRemote {
                scheme: RemoteScheme::Ssh,
                host: Some("host".to_string()),
                port: None,
                path: "owner/repo".to_string(),
            }
        );
        // No user: still an scp-like remote.
        assert_eq!(parsed("host:owner/repo").host.as_deref(), Some("host"));
        // An absolute path is a valid SSH remote (git invokes SSH
        // for it); the split that needs a relative path refuses it,
        // not the parser.
        assert_eq!(
            parsed("git@host:/srv/repo.git").path,
            "/srv/repo.git".to_string()
        );
    }

    #[test]
    fn scheme_url_keeps_an_encoded_userinfo_separator_raw() {
        // Plusky CR on #1264: routing `url_host` through this
        // parser first regressed the decode-aware userinfo strip
        // by stripping here — but `%40` is data inside the host
        // name for the transport guard (`is_loopback_url`:
        // `http://user%40127.0.0.1/x` is not loopback, plusky CR
        // on #1255), so this parser keeps the raw library host
        // and the credential hygiene lives in `url_host`'s
        // pre-strip. An encoded separator fails the parse
        // outright here: the `url` crate reads no host for it.
        for bad in [
            "https://user:s3cr3t-token%40codeberg.org:443/owner/repo",
            "https://user:s3cr3t-token%40codeberg.org:8443/owner/repo",
            "https://user%40codeberg.org:443/owner/repo",
            "https://user:s3cr3t-token%2540codeberg.org:443/owner/repo",
            "https://user:pass%40[::1]:3000/owner/repo",
        ] {
            assert_eq!(parse_remote_url(bad), None, "{bad}");
        }
    }

    #[test]
    fn scp_like_keeps_an_encoded_userinfo_separator_raw() {
        // The scp-like branch reads the host from `gix-url`, which
        // likewise only splits userinfo at a literal `@` — the
        // encoded separator stays in the raw host here, and the
        // decode-aware strip belongs to the host-key caller.
        assert_eq!(
            parsed("user%40code.opensuse.org:owner/repo.git")
                .host
                .as_deref(),
            Some("user%40code.opensuse.org")
        );
    }

    #[test]
    fn scheme_dispatch_uses_the_leading_separator_only() {
        // OCR on the libraries redo: a `://` in the path, query,
        // or fragment is not the scheme's separator, so dispatch
        // routes on the leading separator only. gix-url itself
        // refuses a `://` anywhere in an scp-like input
        // ("relative URL without a base", probed live), so such
        // inputs still return `None`: neither library parses them,
        // and the dispatch changes no outcome there. What the
        // dispatch does preserve is the F1 rejection: a leading
        // known-scheme token with no `//` is never read as an
        // scp-like remote with the scheme as its host.
        assert_eq!(parse_remote_url("git@host:owner/repo?x=://abc"), None);
        assert_eq!(parse_remote_url("/tmp/foo?x=://bar"), None);
        // The F1 rejection survives the redispatch.
        assert_eq!(
            parse_remote_url("https:example.org/owner/repo?x=://abc"),
            None
        );
        // The helper form does not rescue it either: gix-url
        // reads https::... as a remote helper whose address may
        // carry a ://, so without the leading-scheme rejection
        // this would classify as Other instead of refusing.
        for bad in [
            "https::example.org/owner/repo?x=://abc",
            "ssh::example.org/owner/repo?x=://abc",
            "file::example.org/owner/repo?x=://abc",
        ] {
            assert_eq!(parse_remote_url(bad), None, "{bad}");
        }
        assert_eq!(
            parse_remote_url("ssh:example.org/owner/repo?x=://abc"),
            None
        );
        // A leading `://` still takes the scheme branch, query
        // `://` included; a query without `://` still parses
        // scp-like.
        let https = parsed("https://host/path?x=://user:pass@evil");
        assert_eq!(https.scheme, RemoteScheme::Https);
        assert_eq!(https.host.as_deref(), Some("host"));
        let remote = parsed("git@host:owner/repo?x=abc");
        assert_eq!(remote.scheme, RemoteScheme::Ssh);
        assert_eq!(remote.host.as_deref(), Some("host"));
        assert_eq!(remote.path, "owner/repo?x=abc");
        // The bracketed-IPv6 scp-like form rewrites to ssh://
        // before parsing, so a :// in its path query is path text
        // the same way, not the scheme separator.
        let remote = parsed("git@[::1]:owner/repo?x=://abc");
        assert_eq!(remote.scheme, RemoteScheme::Ssh);
        assert_eq!(remote.host.as_deref(), Some("::1"));
        assert_eq!(remote.path, "owner/repo?x=://abc");
    }

    #[test]
    fn bracket_in_path_is_not_the_host() {
        // A `[` in the path must not be read as part
        // of the authority.
        let remote = parsed("git@other.invalid:repo[1].git");
        assert_eq!(remote.scheme, RemoteScheme::Ssh);
        assert_eq!(remote.host.as_deref(), Some("other.invalid"));
        assert_eq!(remote.path, "repo[1].git");
    }

    #[test]
    fn double_colon_is_ssh_with_a_user_and_a_helper_without() {
        // Git invokes SSH for `git@host::cmd` and
        // treats bare `host::cmd` as a remote-helper transport.
        assert_eq!(parsed("git@host::cmd").scheme, RemoteScheme::Ssh);
        assert_eq!(parsed("git@host::cmd").path, ":cmd");
        assert_eq!(parsed("host::cmd").scheme, RemoteScheme::Other);
        assert_eq!(parsed("127.0.0.1::/bin/true").scheme, RemoteScheme::Other);
    }

    #[test]
    fn ext_is_a_distinct_helper_not_ssh() {
        assert_eq!(parsed("ext::/bin/true").scheme, RemoteScheme::Other);
    }

    #[test]
    fn scheme_url_rejects_whatwg_ignored_characters_in_scheme() {
        // The `url` crate strips tab/LF/CR anywhere, so
        // `ht\ttps://...` would classify as Https while the raw
        // spelling is no https URL.
        for bad in [
            "ht\ttps://github.com/owner/repo",
            "ht\ntps://github.com/owner/repo",
            "ht\rtps://github.com/owner/repo",
        ] {
            assert_eq!(parse_remote_url(bad), None, "{bad:?}");
        }
        // WHATWG also trims leading/trailing
        // C0 controls and spaces, so a leading space, vertical tab,
        // form feed, NUL, or other C0 byte before the scheme must be
        // rejected too — and a space or control byte inside the raw
        // scheme is no scheme at all.
        for bad in [
            " https://github.com/owner/repo",
            "\u{b}https://github.com/owner/repo",
            "\u{c}https://github.com/owner/repo",
            "\u{0}https://github.com/owner/repo",
            "\u{1}https://github.com/owner/repo",
            "\u{1f}https://github.com/owner/repo",
            "\thttps://github.com/owner/repo",
            "ht tps://github.com/owner/repo",
            "https ://github.com/owner/repo",
        ] {
            assert_eq!(parse_remote_url(bad), None, "{bad:?}");
        }
        // Mixed-case schemes still classify.
        assert_eq!(
            parsed("HTTPS://github.com/owner/repo").scheme,
            RemoteScheme::Https
        );
        assert_eq!(
            parsed("Http://github.com/owner/repo").scheme,
            RemoteScheme::Http
        );
    }

    #[test]
    fn scheme_url_rejects_misplaced_scheme_delimiter() {
        // The raw split takes the FIRST `://`,
        // which may sit in the query or fragment while WHATWG
        // parsing recovers the real scheme — so
        // `https:example.org/owner/repo?x=://abc` would otherwise
        // check `abc` as the authority and classify as Https while
        // git rejects the protocol
        // `https:example.org/owner/repo?x=`. The raw scheme must
        // equal the parsed scheme.
        for bad in [
            "https:example.org/owner/repo?x=://abc",
            "https:example.org/owner/repo#x=://abc",
            "ssh:example.org/owner/repo?x=://abc",
            "file:example.org/owner/repo?x=://abc",
        ] {
            assert_eq!(parse_remote_url(bad), None, "{bad:?}");
        }
        // A `://` in the query AFTER a real scheme delimiter is
        // fine: the first delimiter is the scheme's.
        assert_eq!(
            parsed("https://example.org/owner/repo?x=://abc").scheme,
            RemoteScheme::Https
        );
        // Mixed-case schemes still classify.
        assert_eq!(
            parsed("HtTpS://github.com/owner/repo").scheme,
            RemoteScheme::Https
        );
        assert_eq!(
            parsed("GIT+SSH://git@github.com/owner/repo").scheme,
            RemoteScheme::Ssh
        );
    }

    #[test]
    fn scheme_url_rejects_whatwg_ignored_characters_in_authority() {
        // Tab, newline, and carriage return
        // are removed anywhere by the `url` crate, a backslash is a
        // `/` for special schemes, and leading/trailing C0 controls
        // and spaces are trimmed, so `https://git\thub.com/...`
        // would otherwise read as host github.com — the same
        // normalization gap as the scheme check above.
        for bad in [
            "https://git\thub.com/owner/repo",
            "https://git\nhub.com/owner/repo",
            "https://git\rhub.com/owner/repo",
            "https://user:pass@git\thub.com/owner/repo",
            "https://example.org:44\t3/owner/repo",
            "https://github.com\\evil.com/owner/repo",
            "https://git\\hub.com/owner/repo",
            "https://\u{1}github.com/owner/repo",
            "https://github.com /owner/repo",
        ] {
            assert_eq!(parse_remote_url(bad), None, "{bad:?}");
        }
        // The real spelling still classifies.
        assert_eq!(
            parsed("https://github.com/owner/repo").host.as_deref(),
            Some("github.com")
        );
    }

    #[test]
    fn scp_like_remote_rejects_leading_whatwg_ignored_characters() {
        // Gix-url trims leading
        // whitespace/C0 before the host, so ` git@github.com:...`
        // would otherwise read as host github.com — git treats it
        // as a local path, and the host must come from the raw
        // spelling.
        for bad in [
            " git@github.com:owner/repo",
            " git@[::1]:owner/repo",
            "\tgit@github.com:owner/repo",
            "\u{b}git@github.com:owner/repo",
            "\u{c}git@github.com:owner/repo",
            "\u{0}git@github.com:owner/repo",
        ] {
            assert_eq!(parse_remote_url(bad), None, "{bad:?}");
        }
        // A local path keeps its spelling, junk included: no host
        // is derived from it, so there is nothing to confuse.
        assert_eq!(
            parsed(" ./relative/path").path,
            " ./relative/path".to_string()
        );
        assert_eq!(
            parsed("git@github.com:owner/repo").host.as_deref(),
            Some("github.com")
        );
    }

    #[test]
    fn bracketed_ipv6_scp_host_needs_the_rewrite() {
        // gix-url rejects `user@[...]` in scp-like form; the
        // rewrite to `ssh://` form parses it, and the path keeps
        // its scp-like shape (no leading `/`).
        let remote = parsed("git@[::1]:owner/repo");
        assert_eq!(remote.scheme, RemoteScheme::Ssh);
        assert_eq!(remote.host.as_deref(), Some("::1"));
        assert_eq!(remote.path, "owner/repo");
        // Without a user the library parses the scp-like spelling
        // directly.
        assert_eq!(parsed("[::1]:owner/repo").host.as_deref(), Some("::1"));
    }

    #[test]
    fn malformed_bracketed_authority_is_rejected_not_rewritten() {
        // `git@other[::1]:owner/repo` names a host the
        // rewrite would silently drop — the remote is rejected, not
        // rewritten to `ssh://git@[::1]/owner/repo`, and the library
        // on its own reads it as host `other[` with path
        // `:1]:owner/repo`, which is no better.
        assert_eq!(parse_remote_url("git@other[::1]:owner/repo"), None);
        assert_eq!(parse_remote_url("git@other[example.org]:owner/repo"), None);
        // A bracket the rewrite cannot close is malformed the same
        // way, with or without a user.
        assert_eq!(parse_remote_url("git@[::1]extra:owner/repo"), None);
        assert_eq!(parse_remote_url("git@[::1:owner/repo"), None);
        assert_eq!(parse_remote_url("[::1]extra:owner/repo"), None);
    }

    #[test]
    fn bracket_in_path_is_not_rewritten_as_a_host() {
        // A `[` after the path separator is path text, not an
        // authority: the rewrite must leave it alone.
        let remote = parsed("host:path@[::1]:owner/repo");
        assert_eq!(remote.scheme, RemoteScheme::Ssh);
        assert_eq!(remote.host.as_deref(), Some("host"));
        assert_eq!(remote.path, "path@[::1]:owner/repo");
        // An `@` inside the username still rewrites.
        let remote = parsed("user@x@[::1]:owner/repo");
        assert_eq!(remote.scheme, RemoteScheme::Ssh);
        assert_eq!(remote.host.as_deref(), Some("::1"));
        assert_eq!(remote.path, "owner/repo");
    }

    #[test]
    fn slash_before_the_authority_is_a_local_path_not_an_ssh_host() {
        // `dir/git@[::1]:owner/repo` is a local path —
        // git invokes local upload-pack for it, not SSH — so the
        // bracket rewrite must not invent an SSH host for it. The
        // library reads the slash before the first `:` as local.
        let remote = parsed("dir/git@[::1]:owner/repo");
        assert_eq!(remote.scheme, RemoteScheme::Local);
        assert_eq!(remote.host, None);
        // The plain user@host form still rewrites.
        assert_eq!(parsed("git@[::1]:owner/repo").host.as_deref(), Some("::1"));
    }

    #[test]
    #[cfg(windows)]
    fn backslash_before_the_authority_is_a_local_path_not_an_ssh_host() {
        // On Windows a backslash is a path separator too, so
        // `dir\git@[::1]:owner/repo` is a local path — git invokes
        // local upload-pack for it, not SSH — and the bracket
        // rewrite must not invent an SSH host for it. The rewrite
        // is skipped, so the input passes through unchanged; the
        // library then rejects the bracketed scp-like spelling
        // (it splits the authority at the first `:` — inside the
        // brackets), so the remote is refused, not rewritten.
        assert_eq!(
            rewrite_bracketed_scp_host("dir\\git@[::1]:owner/repo"),
            Some("dir\\git@[::1]:owner/repo".to_string())
        );
        assert_eq!(parse_remote_url("dir\\git@[::1]:owner/repo"), None);
    }

    #[test]
    #[cfg(not(windows))]
    fn backslash_user_still_rewrites_on_unix() {
        // On Unix a backslash is a filename character, not a path
        // separator, so the rewrite still runs for
        // `dir\git@...` (a domain user): the Windows-only guard
        // must not change Unix behaviour. The parse still refuses
        // the rewritten form — gix-url rejects the raw backslash
        // ("invalid domain character") — so the end-to-end outcome
        // stays None on both platforms; only the rewrite differs.
        assert_eq!(
            rewrite_bracketed_scp_host("dir\\git@[::1]:owner/repo"),
            Some("ssh://dir\\git@[::1]/owner/repo".to_string())
        );
        assert_eq!(parse_remote_url("dir\\git@[::1]:owner/repo"), None);
    }

    #[test]
    fn bracketed_ipv6_and_bare_literal_stay_distinct() {
        // `[::1]:2222` is host ::1 port 2222;
        // `[::1:2222]` is the literal ::1:2222 with no port.
        let with_port = parsed("https://[::1]:2222/x");
        assert_eq!(with_port.host.as_deref(), Some("::1"));
        assert_eq!(with_port.port, Some(2222));
        let bare = parsed("https://[::1:2222]/x");
        assert_eq!(bare.host.as_deref(), Some("::1:2222"));
        assert_eq!(bare.port, None);
    }

    #[test]
    fn drive_letter_path_is_local_only_on_windows() {
        // A drive-letter path is a local path, not a remote — on
        // Windows only. On Unix the same spelling is an scp-like
        // remote with a one-letter host: git invokes SSH for it.
        #[cfg(windows)]
        assert_eq!(parse_remote_url("C:\\repo"), None);
        #[cfg(windows)]
        assert_eq!(parse_remote_url("c:\\Users\\repo"), None);
        #[cfg(not(windows))]
        assert_eq!(parsed("C:\\repo").scheme, RemoteScheme::Ssh);
        #[cfg(not(windows))]
        assert_eq!(parsed("C:\\repo").host.as_deref(), Some("c"));
        #[cfg(not(windows))]
        assert_eq!(parsed("c:\\Users\\repo").scheme, RemoteScheme::Ssh);
        #[cfg(not(windows))]
        assert_eq!(parsed("c:\\Users\\repo").host.as_deref(), Some("c"));
        // A forward-slash drive spelling parses the same way on Unix.
        #[cfg(not(windows))]
        assert_eq!(parsed("C:/repo").scheme, RemoteScheme::Ssh);
        #[cfg(not(windows))]
        assert_eq!(parsed("C:/repo").host.as_deref(), Some("c"));
        // A one-letter host with a plain relative path still parses —
        // except on Windows, where `c:repo` is a drive-relative local
        // path (git agrees): the library reads it as a file path, so
        // the parse yields a Local remote with no host, not None —
        // local paths return Some(Local) in this module.
        #[cfg(not(windows))]
        assert_eq!(parsed("c:repo").host.as_deref(), Some("c"));
        #[cfg(windows)]
        assert_eq!(
            parsed("c:repo"),
            ParsedRemote {
                scheme: RemoteScheme::Local,
                host: None,
                port: None,
                path: "c:repo".to_string(),
            }
        );
    }

    #[test]
    fn windows_drive_path_shape_cases() {
        // The shape is pinned on every platform; only its
        // application in parse_scp_like is Windows-gated.
        assert!(windows_drive_path_shape("C:\\repo"));
        assert!(windows_drive_path_shape("c:\\Users\\repo"));
        assert!(windows_drive_path_shape("Z:\\"));
        assert!(!windows_drive_path_shape("C:/repo"));
        assert!(!windows_drive_path_shape("C:repo"));
        assert!(!windows_drive_path_shape("CC:\\repo"));
        assert!(!windows_drive_path_shape("1:\\repo"));
        assert!(!windows_drive_path_shape("C:"));
        assert!(!windows_drive_path_shape(""));
        assert!(!windows_drive_path_shape("host:owner/repo"));
    }

    #[test]
    fn local_paths_are_local_not_ssh() {
        assert_eq!(parsed("/tmp/foo::bar").scheme, RemoteScheme::Local);
        assert_eq!(parsed("/srv/repo.git").scheme, RemoteScheme::Local);
        assert_eq!(parse_remote_url(""), None);
        // A file:// URL names a local path, with or without a host.
        let remote = parsed("file:///srv/repo.git");
        assert_eq!(remote.scheme, RemoteScheme::Local);
        assert_eq!(remote.host, None);
        assert_eq!(remote.path, "/srv/repo.git");
        let remote = parsed("file://host/srv/repo.git");
        assert_eq!(remote.scheme, RemoteScheme::Local);
        assert_eq!(remote.host.as_deref(), Some("host"));
        assert_eq!(remote.path, "/srv/repo.git");
    }

    #[test]
    fn scheme_urls_keep_escapes_and_resolve_dots() {
        // The `url` crate keeps `%2F` encoded in the path (it is a
        // segment separator only when literal) and resolves dot
        // segments, matching git's path matching.
        assert_eq!(
            parsed("https://host/a%2Fb/repo").path,
            "/a%2Fb/repo".to_string()
        );
        assert_eq!(
            parsed("https://host/gitea/../other/repo.git").path,
            "/other/repo.git".to_string()
        );
    }

    #[test]
    fn ssh_aliases_and_empty_authority() {
        assert_eq!(
            parsed("git+ssh://host/owner/repo").scheme,
            RemoteScheme::Ssh
        );
        assert_eq!(
            parsed("ssh+git://host/owner/repo").scheme,
            RemoteScheme::Ssh
        );
        // The `url` crate reads `https:///owner/repo` as a host
        // named `owner`; the raw-authority check refuses it.
        assert_eq!(parse_remote_url("https:///owner/repo"), None);
        assert_eq!(parse_remote_url("https://"), None);
        // Unknown schemes are not forge remotes.
        assert_eq!(parsed("ftp://host/x").scheme, RemoteScheme::Other);
    }
}
