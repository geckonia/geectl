//! The literal `baselibs.conf` grammar.
//!
//! Model only, no policy: what a line *is*, never what a
//! consumer does about it. Two literal surfaces share this
//! module because consumers judge the same file two ways:
//!
//! - [`parse_baselibs_conf`] / [`parse_baselibs_deb_conf`]:
//!   the `mkbaselibs` directive grammar — naming, `block!`,
//!   target declarations,
//!   dependency/scriptlet/`autoreqprov` directives, and
//!   filter/placement shaping lines, each with its package
//!   section and `arch`/`targettype`/`targetarch` prefixes.
//!   Generation, refusal bounds, and rendering are consumer
//!   policy over this model; a line outside the grammar is
//!   recorded as [`BaselibsUnrecognised`] with its section,
//!   never dropped and never guessed at, so a stricter
//!   consumer refusal layer is not weakened by the shared
//!   grammar.
//! - [`baselibs_package_references`]: the package-reference
//!   grammar the source check judges — every naming form
//!   the directive grammar models (bare, `package <name>`,
//!   prefixed, indented) and every `package <name>`
//!   segment of a configuration directive, with lines
//!   that name no plain package reported unjudged with
//!   their reason instead of passing silently. Whether a
//!   reference is stale, and what an unjudged line means
//!   for a submission, is consumer policy.
//!
//! The surfaces deliberately differ where the tools they
//! model differ, and only there:
//!
//! - For rpm, `mkbaselibs` collects dotted names into an
//!   inert section (the deb collection charset names
//!   them); the reference grammar judges dotted names as
//!   references.
//! - Header configuration naming no package — prefixes
//!   alone, the `arch <src> <dst>` pair for a known target
//!   architecture, a `targetname` template, a `targets`
//!   declaration — is silent in
//!   the reference grammar, where nothing can be stale.
//!   The directive grammar records prefixes alone as
//!   unrecognised (they narrow nothing, so the following
//!   naming must not apply unnarrowed in silence) and
//!   reads the `arch` pair's second architecture as a
//!   bare naming, as stock collection does.
//! - Indented or prefixed directive, filter, and `block!`
//!   lines name no built package and are silent in the
//!   reference grammar; indented naming is judged like
//!   unindented naming, as `mkbaselibs` trims indentation.
//!
//! Both surfaces strip one leading UTF-8 BOM and a
//! trailing comment (a `#` after whitespace outside a
//! quoted value), and both read a directive or shaping
//! word alone, with no value, as a bare naming: name
//! collection runs before directive reading, in the deb
//! grammar as in the rpm one. No surface is an
//! approximation of another.

/// The `arch`/`targettype`/`targetarch` prefixes narrowing
/// one config line, stripped once each in that order with
/// one exact value each, as `mkbaselibs` strips them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct BaselibsPrefixes {
    /// The `arch <value>` prefix.
    pub arch: Option<String>,
    /// The `targettype <value>` prefix.
    pub targettype: Option<String>,
    /// The `targetarch <value>` prefix.
    pub targetarch: Option<String>,
}

impl BaselibsPrefixes {
    /// Whether every present prefix matches one target
    /// `(target arch, target type)` for a package built for
    /// `arch`.
    pub fn matches(&self, arch: &str, target: &(&str, &str)) -> bool {
        self.arch.as_deref().is_none_or(|prefix| prefix == arch)
            && self
                .targettype
                .as_deref()
                .is_none_or(|prefix| prefix == target.1)
            && self
                .targetarch
                .as_deref()
                .is_none_or(|prefix| prefix == target.0)
    }

    /// Prefix words on the line, for locating the value
    /// after them in the original line text.
    fn words(&self) -> usize {
        2 * [
            self.arch.is_some(),
            self.targettype.is_some(),
            self.targetarch.is_some(),
        ]
        .into_iter()
        .filter(|present| *present)
        .count()
    }
}

/// One package a `baselibs.conf` names, with the prefixes
/// that narrow when the naming applies.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BaselibsNamed {
    /// The named package.
    pub name: String,
    /// The prefixes narrowing the naming line.
    pub prefixes: BaselibsPrefixes,
}

/// The package section a line sits in: the last naming line
/// seen, as stock tracks the current package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaselibsSection {
    /// Before any package line.
    All,
    /// A literal package section.
    Named(String),
    /// A regex package section (`package /.../`), carrying
    /// the pattern as written.
    Regex(String),
    /// A package section stock never collects (a dotted rpm
    /// name).
    Inert,
}

/// One `block!` line: its package section and the prefixes
/// narrowing the targets it blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselibsBlocked {
    /// The section the `block!` sits in.
    pub section: BaselibsSection,
    /// The prefixes narrowing the `block!` line.
    pub prefixes: BaselibsPrefixes,
    /// File order among shaping, directive, and `block!`
    /// lines.
    pub order: usize,
}

/// One locally declared target: `targets
/// <targetarch>[:<targettype>] ...`, optionally behind an
/// `arch <arch>` source restriction (`None` applies to
/// every architecture).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselibsTarget {
    /// The source architecture the declaration is narrowed
    /// to, if any.
    pub source: Option<String>,
    /// The declared target architecture.
    pub target_arch: String,
    /// The declared target type, empty when the declaration
    /// carries no `:<targettype>`.
    pub target_type: String,
}

/// A line outside the modelled grammar, with the package
/// section it sits in: stock dies on such a line only when
/// the section matches a built package (or before any
/// package line), so the section decides relevance for the
/// consumer's refusal policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselibsUnrecognised {
    /// The section the line sits in.
    pub section: BaselibsSection,
    /// The line as written, trimmed.
    pub line: String,
}

/// A filter rule or placement directive word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaselibsShapingKind {
    /// `extension`
    Extension,
    /// `prefix`
    Prefix,
    /// `configdir`
    ConfigDir,
    /// `targetname`
    TargetName,
    /// `legacyversion`
    LegacyVersion,
    /// `baselib`, or a bare filter rule (`+`/`-`/`"` line).
    Baselib,
    /// `config`
    Config,
}

impl BaselibsShapingKind {
    /// The directive word as written in the config.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Extension => "extension",
            Self::Prefix => "prefix",
            Self::ConfigDir => "configdir",
            Self::TargetName => "targetname",
            Self::LegacyVersion => "legacyversion",
            Self::Baselib => "baselib",
            Self::Config => "config",
        }
    }

    fn from_word(word: &str) -> Option<Self> {
        Some(match word {
            "extension" => Self::Extension,
            "prefix" => Self::Prefix,
            "configdir" => Self::ConfigDir,
            "targetname" => Self::TargetName,
            "legacyversion" => Self::LegacyVersion,
            "baselib" => Self::Baselib,
            "config" => Self::Config,
            _ => return None,
        })
    }
}

/// One filter rule or placement directive, with the
/// section it sits in, the prefixes narrowing both the
/// section and the line, and its file order. `value` is
/// the raw remainder after the directive word (the whole
/// rule for a bare filter rule), substitutions unapplied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselibsShapingLine {
    /// The section the line sits in.
    pub section: BaselibsSection,
    /// The prefixes on the section's naming line.
    pub section_prefixes: BaselibsPrefixes,
    /// The prefixes on this line.
    pub prefixes: BaselibsPrefixes,
    /// The directive word.
    pub kind: BaselibsShapingKind,
    /// The raw remainder after the directive word.
    pub value: String,
    /// The line as written, trimmed.
    pub line: String,
    /// File order among shaping, directive, and `block!`
    /// lines.
    pub order: usize,
    /// A regex package section precedes this line, so a
    /// `<match1>` substitution could carry its capture.
    pub regex_seen: bool,
}

/// A dependency, scriptlet, or `autoreqprov` directive
/// word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaselibsDirectiveKind {
    /// `provides`
    Provides,
    /// `prereq`
    Prereq,
    /// `requires`
    Requires,
    /// `recommends`
    Recommends,
    /// `supplements`
    Supplements,
    /// `suggests`
    Suggests,
    /// `obsoletes`
    Obsoletes,
    /// `conflicts`
    Conflicts,
    /// `pre`
    Pre,
    /// `prein`
    PreIn,
    /// `post`
    Post,
    /// `postin`
    PostIn,
    /// `preun`
    PreUn,
    /// `postun`
    PostUn,
    /// `autoreqprov`
    AutoreqProv,
}

impl BaselibsDirectiveKind {
    /// The directive word as written in the config.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Provides => "provides",
            Self::Prereq => "prereq",
            Self::Requires => "requires",
            Self::Recommends => "recommends",
            Self::Supplements => "supplements",
            Self::Suggests => "suggests",
            Self::Obsoletes => "obsoletes",
            Self::Conflicts => "conflicts",
            Self::Pre => "pre",
            Self::PreIn => "prein",
            Self::Post => "post",
            Self::PostIn => "postin",
            Self::PreUn => "preun",
            Self::PostUn => "postun",
            Self::AutoreqProv => "autoreqprov",
        }
    }

    fn from_word(word: &str) -> Option<Self> {
        Some(match word {
            "provides" => Self::Provides,
            "prereq" => Self::Prereq,
            "requires" => Self::Requires,
            "recommends" => Self::Recommends,
            "supplements" => Self::Supplements,
            "suggests" => Self::Suggests,
            "obsoletes" => Self::Obsoletes,
            "conflicts" => Self::Conflicts,
            "pre" => Self::Pre,
            "prein" => Self::PreIn,
            "post" => Self::Post,
            "postin" => Self::PostIn,
            "preun" => Self::PreUn,
            "postun" => Self::PostUn,
            "autoreqprov" => Self::AutoreqProv,
            _ => return None,
        })
    }
}

/// One dependency, scriptlet, or `autoreqprov` directive,
/// with the section it sits in and the prefixes narrowing
/// both the section and the line. `value` is the raw
/// remainder after the directive word, substitutions
/// unapplied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselibsDirective {
    /// The section the line sits in.
    pub section: BaselibsSection,
    /// The prefixes on the section's naming line.
    pub section_prefixes: BaselibsPrefixes,
    /// The prefixes on this line.
    pub prefixes: BaselibsPrefixes,
    /// The directive word.
    pub kind: BaselibsDirectiveKind,
    /// The raw remainder after the directive word.
    pub value: String,
    /// The line as written, trimmed.
    pub line: String,
    /// File order among shaping, directive, and `block!`
    /// lines.
    pub order: usize,
    /// A regex package section precedes this line, so a
    /// `<match1>` substitution could carry its capture.
    pub regex_seen: bool,
}

/// The parsed `baselibs.conf` directive grammar: named
/// packages, `block!` lines, locally declared targets,
/// lines outside the modelled grammar, and the shaping
/// and directive lines in file order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BaselibsConf {
    /// Packages the config names.
    pub named: Vec<BaselibsNamed>,
    /// `block!` lines.
    pub blocked: Vec<BaselibsBlocked>,
    /// Locally declared targets.
    pub targets: Vec<BaselibsTarget>,
    /// Lines outside the modelled grammar.
    pub unrecognised: Vec<BaselibsUnrecognised>,
    /// Filter rules and placement directives in file order.
    pub shaping: Vec<BaselibsShapingLine>,
    /// Dependency, scriptlet, and `autoreqprov` directives
    /// in file order.
    pub directives: Vec<BaselibsDirective>,
}

/// The remainder of a config line after `words`
/// whitespace-separated words, trimmed: a directive value
/// with its internal spacing preserved.
fn line_remainder(line: &str, words: usize) -> &str {
    let mut rest = line;
    for _ in 0..words {
        rest = rest.trim_start();
        rest = rest
            .split_once(char::is_whitespace)
            .map(|(_, remainder)| remainder)
            .unwrap_or("");
    }
    rest.trim_start()
}

/// Parse the `mkbaselibs` directive grammar of a
/// `baselibs.conf` text. Infallible: a line outside the
/// grammar is recorded in [`BaselibsConf::unrecognised`]
/// with its section, and whether that refuses, and where,
/// is the consumer's policy.
pub fn parse_baselibs_conf(text: &str) -> BaselibsConf {
    parse_conf(text, false)
}

/// Parse the `mkbaselibs` directive grammar of a
/// `baselibs-deb.conf` text: the same grammar as
/// [`parse_baselibs_conf`], except the deb name-collection
/// charset (`get_debpkgnames`) names dotted packages
/// instead of collecting them into an inert section.
/// Whether a named package is a valid Debian package name
/// is consumer policy over this model.
pub fn parse_baselibs_deb_conf(text: &str) -> BaselibsConf {
    parse_conf(text, true)
}

fn parse_conf(text: &str, deb: bool) -> BaselibsConf {
    // A single initial UTF-8 BOM is an encoding marker,
    // not part of the first line.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut conf = BaselibsConf::default();
    // The package section a line sits in: the last naming
    // line seen, as stock tracks the current package.
    let mut section = BaselibsSection::All;
    let mut section_prefixes = BaselibsPrefixes::default();
    let mut order = 0usize;
    let mut regex_seen = false;
    let mut named_seen: std::collections::HashSet<BaselibsNamed> = std::collections::HashSet::new();
    for line in text.lines() {
        let line = strip_trailing_comment(line.trim());
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // A bare line starting `+`, `-`, or `"` is a
        // baselib filter rule in stock, never a package
        // name: a package so named needs the `package`
        // form.
        if line.starts_with(['+', '-', '"']) {
            conf.shaping.push(BaselibsShapingLine {
                section: section.clone(),
                section_prefixes: section_prefixes.clone(),
                prefixes: BaselibsPrefixes::default(),
                kind: BaselibsShapingKind::Baselib,
                value: line.to_owned(),
                line: line.to_owned(),
                order,
                regex_seen,
            });
            order += 1;
            continue;
        }
        if is_collected_name(line, deb) {
            section = BaselibsSection::Named(line.to_owned());
            section_prefixes = BaselibsPrefixes::default();
            // An identical naming is one entry whichever
            // form spells it, bare included: a bare name
            // and the same `package <name>` are the same
            // naming, not two.
            let named = BaselibsNamed {
                name: line.to_owned(),
                prefixes: BaselibsPrefixes::default(),
            };
            if named_seen.insert(named.clone()) {
                conf.named.push(named);
            }
            continue;
        }
        let mut tokens: Vec<&str> = line.split_whitespace().collect();
        // Local target declarations: `arch <arch> targets
        // <targetarch>[:<targettype>] ...`, or a bare
        // `targets` line applying to every architecture.
        let targets_at = if tokens.first() == Some(&"targets") {
            Some((None, 1))
        } else if tokens.len() > 2 && tokens[0] == "arch" && tokens[2] == "targets" {
            Some((Some(tokens[1].to_owned()), 3))
        } else {
            None
        };
        if let Some((source, start)) = targets_at {
            // A target is `<arch>` or `<arch>:<type>`, each
            // part a plain arch-shaped token: an empty
            // type, a second colon, a comma (stock splits
            // the list on whitespace only, so a comma list
            // is one malformed token, not two targets), or
            // a placeholder makes the whole declaration
            // unrecognised instead of a definite target no
            // generation can match. The source arch is
            // judged the same way.
            let malformed_target = tokens[start..]
                .iter()
                .any(|target| !is_target_token(target));
            if start == tokens.len()
                || malformed_target
                || source.as_deref().is_some_and(|arch| !is_arch_token(arch))
            {
                conf.unrecognised.push(BaselibsUnrecognised {
                    section: section.clone(),
                    line: line.to_owned(),
                });
                continue;
            }
            for target in &tokens[start..] {
                let (target_arch, target_type) = match target.split_once(':') {
                    Some((target_arch, target_type)) => (target_arch, target_type),
                    None => (*target, ""),
                };
                conf.targets.push(BaselibsTarget {
                    source: source.clone(),
                    target_arch: target_arch.to_owned(),
                    target_type: target_type.to_owned(),
                });
            }
            continue;
        }
        // Prefixes as mkbaselibs strips them: `arch` once,
        // then `targettype` once, then `targetarch` once,
        // each one exact value. A repeated or out-of-order
        // prefix stays in the line and makes it
        // unrecognised below instead of narrowing by a
        // grammar stock does not have. A substitution value
        // (`<targettype>`) or a value no arch or target
        // type can spell (a colon or comma in it) is
        // likewise unmodelled. A line of
        // prefixes alone names and narrows nothing: it is
        // recorded unrecognised below, never dropped, so
        // the following naming cannot apply unnarrowed in
        // silence behind a consumer refusal layer.
        let mut prefixes = BaselibsPrefixes::default();
        let mut unmodelled_prefix = false;
        for kind in ["arch", "targettype", "targetarch"] {
            if tokens.len() >= 2 && tokens[0] == kind {
                if !is_arch_token(tokens[1]) {
                    unmodelled_prefix = true;
                    break;
                }
                let value = Some(tokens[1].to_owned());
                match kind {
                    "arch" => prefixes.arch = value,
                    "targettype" => prefixes.targettype = value,
                    _ => prefixes.targetarch = value,
                }
                tokens.drain(..2);
            }
        }
        if unmodelled_prefix {
            conf.unrecognised.push(BaselibsUnrecognised {
                section: section.clone(),
                line: line.to_owned(),
            });
            continue;
        }
        if tokens.is_empty() {
            conf.unrecognised.push(BaselibsUnrecognised {
                section: section.clone(),
                line: line.to_owned(),
            });
            continue;
        }
        // Naming: `package <name>`, or the bare name stock
        // rewrites to that form after stripping prefixes.
        let name =
            if tokens.len() == 2 && tokens[0] == "package" && is_collected_name(tokens[1], deb) {
                Some(tokens[1])
            } else if tokens.len() == 1
                && is_collected_name(tokens[0], deb)
                && !tokens[0].starts_with(['+', '-', '"'])
            {
                Some(tokens[0])
            } else {
                None
            };
        if let Some(name) = name {
            section = BaselibsSection::Named(name.to_owned());
            section_prefixes = prefixes.clone();
            let named = BaselibsNamed {
                name: name.to_owned(),
                prefixes,
            };
            if named_seen.insert(named.clone()) {
                conf.named.push(named);
            }
            continue;
        }
        if tokens == ["block!"] {
            conf.blocked.push(BaselibsBlocked {
                section: section.clone(),
                prefixes,
                order,
            });
            order += 1;
            continue;
        }
        // A dotted package name is outside the charset
        // stock collects rpm names in (the dot form is the
        // deb variant), so naming it generates nothing in
        // either the `package <name>` or the bare form
        // stock rewrites to it; its section is inert.
        if !deb
            && ((tokens.len() == 2 && tokens[0] == "package" && is_dotted_package_name(tokens[1]))
                || (tokens.len() == 1
                    && is_dotted_package_name(tokens[0])
                    && !tokens[0].starts_with(['+', '-', '"'])))
        {
            section = BaselibsSection::Inert;
            section_prefixes = prefixes;
            continue;
        }
        // A regex package section (`package /.../`) names
        // no package by itself in stock — the named-package
        // gate collects literal names only — so it arms no
        // naming here; a `block!` inside it is judged by
        // the consumer, where the generation targets it
        // could block are known.
        if tokens.len() == 2
            && tokens[0] == "package"
            && tokens[1].starts_with('/')
            && tokens[1].ends_with('/')
            && tokens[1].len() > 2
        {
            section = BaselibsSection::Regex(tokens[1].to_owned());
            section_prefixes = prefixes;
            regex_seen = true;
            continue;
        }
        // Dependency, scriptlet, and `autoreqprov`
        // directives never decide whether generation
        // happens; they are recorded with their section and
        // prefixes and resolved per generated package. The
        // value is the raw remainder after the directive
        // word, spacing inside quotes preserved.
        if tokens.len() >= 2
            && let Some(kind) = BaselibsDirectiveKind::from_word(tokens[0])
        {
            conf.directives.push(BaselibsDirective {
                section: section.clone(),
                section_prefixes: section_prefixes.clone(),
                value: line_remainder(line, prefixes.words() + 1).to_owned(),
                prefixes,
                kind,
                line: line.to_owned(),
                order,
                regex_seen,
            });
            order += 1;
            continue;
        }
        // Filter rules and placement directives never
        // decide whether generation happens; they are
        // recorded with their section and prefixes and
        // evaluated per generated package.
        if tokens.first().is_some_and(|first| {
            first.starts_with(['+', '-', '"'])
                || (tokens.len() >= 2 && BaselibsShapingKind::from_word(first).is_some())
        }) {
            let (kind, value) = if let Some(kind) = BaselibsShapingKind::from_word(tokens[0]) {
                (kind, line_remainder(line, prefixes.words() + 1).to_owned())
            } else {
                (
                    BaselibsShapingKind::Baselib,
                    line_remainder(line, prefixes.words()).to_owned(),
                )
            };
            conf.shaping.push(BaselibsShapingLine {
                section: section.clone(),
                section_prefixes: section_prefixes.clone(),
                prefixes,
                kind,
                value,
                line: line.to_owned(),
                order,
                regex_seen,
            });
            order += 1;
            continue;
        }
        conf.unrecognised.push(BaselibsUnrecognised {
            section: section.clone(),
            line: line.to_owned(),
        });
    }
    conf
}

/// The line without a trailing comment: a `#` after
/// whitespace, outside a quoted value. A `#` inside
/// single or double quotes is directive value, and a
/// comment after a quoted value stays part of the line
/// for the consumer refusal layer to judge, never
/// silently truncated.
fn strip_trailing_comment(line: &str) -> &str {
    let at = [" #", "\t#"]
        .into_iter()
        .filter_map(|marker| line.find(marker))
        .min();
    match at {
        Some(at) if !line[..at].contains(['"', '\'']) => line[..at].trim_end(),
        _ => line,
    }
}

/// Whether a token is shaped like an architecture or
/// target type: alphanumerics, `_`, `-`, and `+`, never
/// empty. A colon, comma, slash, or placeholder in the
/// token is a shape no arch or type spells, so a line
/// carrying it is unrecognised or unjudged rather than
/// definite under a value nothing can match.
fn is_arch_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+'))
}

/// Whether a `targets` token is `<arch>` or
/// `<arch>:<type>` with both parts arch-shaped: exactly
/// the declaration grammar, so an empty type, a second
/// colon, or a comma refuses instead of recording a
/// definite target with a type no generation carries.
fn is_target_token(value: &str) -> bool {
    match value.split_once(':') {
        Some((arch, target_type)) => is_arch_token(arch) && is_arch_token(target_type),
        None => is_arch_token(value),
    }
}

/// The package-name charset `mkbaselibs` collects rpm
/// names in (`get_pkgnames`): `[-+_a-zA-Z0-9]+`, no dot
/// and no first-character restriction — the dotted charset
/// is the deb variant (`get_debpkgnames`).
fn is_package_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '+' | '_'))
}

/// Whether `mkbaselibs` collects `value` as a package
/// name in the rpm charset, or in the deb charset when
/// `deb` (the dotted form included).
fn is_collected_name(value: &str, deb: bool) -> bool {
    is_package_name(value) || (deb && is_dotted_package_name(value))
}

/// A dotted name in the deb charset (`[-+_a-zA-Z0-9.]+`
/// carrying a dot): a real package name stock's rpm
/// collection never picks up.
fn is_dotted_package_name(value: &str) -> bool {
    value.contains('.')
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '+' | '_' | '.'))
}

/// One package reference in a `baselibs.conf` text, with
/// its 1-based line number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselibsPackageReference {
    /// The 1-based line number.
    pub line: usize,
    /// The referenced package name.
    pub name: String,
}

/// Why a `baselibs.conf` line names no plain package the
/// reference grammar can judge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaselibsUnjudgedReason {
    /// A `package` segment of a configuration directive
    /// names no plain package.
    PackageSegmentNamesNoPlainPackage,
    /// Bare tokens follow the first `package` segment of a
    /// configuration directive and belong to no segment.
    TokensAfterPackageSegment,
    /// A single-token line is not a plain package name,
    /// carrying the token as written.
    NotPlainPackageName(String),
    /// A multi-token line that names no plain package
    /// the grammar can judge.
    MultiTokenLine,
}

/// One unjudged `baselibs.conf` line, with its 1-based
/// line number and the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselibsUnjudgedLine {
    /// The 1-based line number.
    pub line: usize,
    /// Why the line was not judged.
    pub reason: BaselibsUnjudgedReason,
}

/// One judged line of the package-reference grammar, in
/// file order: a reference, or a line reported unjudged
/// rather than silently passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaselibsReferenceLine {
    /// A package reference.
    Reference(BaselibsPackageReference),
    /// A line the grammar cannot judge.
    Unjudged(BaselibsUnjudgedLine),
}

/// The package references of a `baselibs.conf` text, in
/// file order, with the lines that name no plain package
/// reported unjudged. Every naming form the directive
/// grammar models is judged: a bare name (a leading `+`
/// allowed unindented), the `package <name>` form,
/// prefixed bare and `package` forms, and indented
/// naming, plus every `package <name>` segment of a
/// configuration directive. Header configuration naming
/// no package — prefixes alone, the `arch <src> <dst>`
/// pair for a known target architecture, a `targetname`
/// template, a `targets` declaration — and indented
/// or prefixed directive, filter, and `block!` lines are
/// silent: nothing they name can be stale. Comments and
/// blank lines are ignored. Anything else — a multi-token
/// line naming no plain package, a placeholder or macro
/// name, out-of-order or repeated prefixes — is unjudged
/// with its line, never silently passed and never guessed
/// at.
pub fn baselibs_package_references(text: &str) -> Vec<BaselibsReferenceLine> {
    // A single initial UTF-8 BOM is an encoding marker,
    // not part of the first line.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line_no = index + 1;
        let indented = line.starts_with(char::is_whitespace);
        let trimmed = strip_trailing_comment(line.trim());
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        judge_reference_line(&tokens, indented, line_no, &mut lines);
    }
    lines
}

/// Judge one non-comment line of the reference grammar.
fn judge_reference_line(
    tokens: &[&str],
    indented: bool,
    line_no: usize,
    lines: &mut Vec<BaselibsReferenceLine>,
) {
    let first = tokens[0];
    // An indented filter rule or `block!` is a directive
    // for the package above it; it names no built package.
    if indented && first.starts_with(['+', '-', '"']) {
        return;
    }
    if indented && first == "block!" {
        if tokens.len() > 1 {
            push_unjudged(lines, line_no, BaselibsUnjudgedReason::MultiTokenLine);
        }
        return;
    }
    if first == "targetname" {
        // A `targetname` template is configuration, except
        // every `package <name>` segment it carries; the
        // word alone is a bare naming, as in the directive
        // grammar.
        if tokens.len() == 1 {
            push_bare_reference(lines, line_no, first);
        } else if tokens.contains(&"package") {
            // The template token is accounted for; only a
            // genuinely extra token before `package` is
            // unjudged.
            judge_package_segments(tokens, 2, line_no, lines);
        } else if tokens.len() > 2 {
            push_unjudged(lines, line_no, BaselibsUnjudgedReason::MultiTokenLine);
        }
        return;
    }
    if first == "targets" && tokens.len() > 1 {
        // A `targets` declaration is header configuration,
        // as in the directive grammar; the word alone is a
        // bare naming (below). Any `package` segment it
        // carries is still judged, the target list before
        // it accounted for. A malformed target token is
        // unjudged, never silent header configuration.
        judge_targets_declaration(tokens, line_no, lines);
        return;
    }
    // Prefixes as the directive grammar strips them:
    // `arch` once, then `targettype` once, then
    // `targetarch` once, each one exact value. A repeated
    // or out-of-order prefix stays in the remainder and
    // makes the line unjudged below instead of narrowing
    // by a grammar stock does not have.
    let mut at = 0;
    let mut arch_only = false;
    for kind in ["arch", "targettype", "targetarch"] {
        if tokens.get(at) == Some(&kind)
            && tokens.get(at + 1).is_some_and(|value| is_arch_token(value))
        {
            arch_only = at == 0 && kind == "arch";
            at += 2;
        }
    }
    if at > 0 {
        let remainder = &tokens[at..];
        // Prefixes alone are header configuration naming
        // no package; the `arch <src> <dst>` pair is the
        // same, where the second token is a known target
        // architecture rather than a bare naming.
        if remainder.is_empty()
            || (arch_only && remainder.len() == 1 && is_known_arch(remainder[0]))
        {
            return;
        }
        judge_reference_remainder(remainder, true, indented, line_no, lines);
        return;
    }
    if matches!(first, "arch" | "targettype" | "targetarch") {
        // The keyword alone is a bare naming; a
        // substitution value (`arch <arch> ...`) is
        // unmodelled, with any package segment still
        // judged.
        if tokens.len() == 1 {
            push_bare_reference(lines, line_no, first);
        } else if tokens.contains(&"package") {
            judge_package_segments(tokens, 0, line_no, lines);
        } else {
            push_unjudged(lines, line_no, BaselibsUnjudgedReason::MultiTokenLine);
        }
        return;
    }
    judge_reference_remainder(tokens, false, indented, line_no, lines);
}

/// Judge the tokens after any prefixes: a naming form, a
/// directive for the package above, or an unjudged line.
fn judge_reference_remainder(
    tokens: &[&str],
    prefixed: bool,
    indented: bool,
    line_no: usize,
    lines: &mut Vec<BaselibsReferenceLine>,
) {
    let first = tokens[0];
    if tokens.len() == 1 {
        // A prefixed `block!` or filter rule names no
        // built package; any other single token is a bare
        // naming, a directive or shaping word alone
        // included.
        if !(prefixed && (first == "block!" || first.starts_with(['+', '-', '"']))) {
            push_bare_reference(lines, line_no, first);
        }
        return;
    }
    if first == "package" {
        judge_package_segments(tokens, 0, line_no, lines);
        return;
    }
    if first == "targets" {
        // A target declaration, bare, indented, or
        // arch-prefixed, is header configuration naming
        // no package, as the directive grammar models
        // it; any `package` segment it carries is still
        // judged, and a malformed target token is
        // unjudged. The word alone is a bare naming,
        // handled above.
        judge_targets_declaration(tokens, line_no, lines);
        return;
    }
    // A directive, shaping, or filter line with a value
    // names no built package itself. Unindented and
    // unprefixed it is outside the judged shapes and
    // reported unjudged, as before; indented or prefixed
    // it belongs to the package above it and is silent.
    if BaselibsDirectiveKind::from_word(first).is_some()
        || BaselibsShapingKind::from_word(first).is_some()
        || first.starts_with(['+', '-', '"'])
    {
        if !prefixed && !indented {
            push_unjudged(lines, line_no, BaselibsUnjudgedReason::MultiTokenLine);
        }
        return;
    }
    if tokens.contains(&"package") {
        judge_package_segments(tokens, 0, line_no, lines);
        return;
    }
    push_unjudged(lines, line_no, BaselibsUnjudgedReason::MultiTokenLine);
}

/// Judge a `targets` declaration's tokens: the target
/// list before any `package` segment is header
/// configuration when every token is a well-formed
/// `<arch>[:<type>]`, and unjudged when one is not, so a
/// malformed declaration never passes silently. A
/// `package` segment it carries is judged either way.
fn judge_targets_declaration(
    tokens: &[&str],
    line_no: usize,
    lines: &mut Vec<BaselibsReferenceLine>,
) {
    let at = tokens
        .iter()
        .position(|token| *token == "package")
        .unwrap_or(tokens.len());
    if at < tokens.len() {
        judge_package_segments(tokens, at, line_no, lines);
    }
    if tokens[1..at].iter().any(|target| !is_target_token(target)) {
        push_unjudged(lines, line_no, BaselibsUnjudgedReason::MultiTokenLine);
    }
}

/// Judge every `package <name>` segment in `tokens`; the
/// first `accounted` tokens are configuration the caller
/// already read. A second segment is judged like the
/// first, never silently passed behind it; tokens before
/// the first segment that nobody accounted for, and bare
/// tokens after a segment, are reported unjudged while
/// the segments themselves are still judged.
fn judge_package_segments(
    tokens: &[&str],
    accounted: usize,
    line_no: usize,
    lines: &mut Vec<BaselibsReferenceLine>,
) {
    let mut covered = vec![false; tokens.len()];
    let mut first_segment = None;
    for (at, token) in tokens.iter().enumerate() {
        if *token != "package" {
            continue;
        }
        first_segment.get_or_insert(at);
        covered[at] = true;
        if at + 1 < tokens.len() {
            covered[at + 1] = true;
        }
        match tokens.get(at + 1) {
            Some(name) if is_package_name_shape(name) => {
                lines.push(BaselibsReferenceLine::Reference(BaselibsPackageReference {
                    line: line_no,
                    name: (*name).to_string(),
                }));
            }
            _ => push_unjudged(
                lines,
                line_no,
                BaselibsUnjudgedReason::PackageSegmentNamesNoPlainPackage,
            ),
        }
    }
    let Some(first) = first_segment else {
        return;
    };
    if covered[first..].iter().any(|covered| !covered) {
        push_unjudged(
            lines,
            line_no,
            BaselibsUnjudgedReason::TokensAfterPackageSegment,
        );
    }
    if first > accounted {
        push_unjudged(lines, line_no, BaselibsUnjudgedReason::MultiTokenLine);
    }
}

/// Judge a single bare token as a package reference, a
/// leading `+` allowed.
fn push_bare_reference(lines: &mut Vec<BaselibsReferenceLine>, line_no: usize, token: &str) {
    let name = token.strip_prefix('+').unwrap_or(token);
    if is_package_name_shape(name) {
        lines.push(BaselibsReferenceLine::Reference(BaselibsPackageReference {
            line: line_no,
            name: name.to_string(),
        }));
    } else {
        push_unjudged(
            lines,
            line_no,
            BaselibsUnjudgedReason::NotPlainPackageName(token.to_string()),
        );
    }
}

fn push_unjudged(
    lines: &mut Vec<BaselibsReferenceLine>,
    line_no: usize,
    reason: BaselibsUnjudgedReason,
) {
    lines.push(BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
        line: line_no,
        reason,
    }));
}

/// Whether a token is a known target architecture, for
/// reading `arch <src> <dst>` as header configuration
/// rather than a bare naming of the destination. An
/// unknown architecture is judged as a naming, so a new
/// architecture fails closed as an unjudged-looking
/// reference instead of passing silently.
fn is_known_arch(value: &str) -> bool {
    matches!(
        value,
        "x86_64"
            | "i386"
            | "i486"
            | "i586"
            | "i686"
            | "aarch64"
            | "armv6l"
            | "armv6hl"
            | "armv7l"
            | "armv7hl"
            | "ppc"
            | "ppc64"
            | "ppc64le"
            | "s390"
            | "s390x"
            | "riscv64"
            | "loongarch64"
            | "sparc64"
            | "alpha"
            | "ia64"
            | "hppa"
            | "m68k"
            | "sh4"
    )
}

/// Whether a token is shaped like a plain package name:
/// the RPM name characters, no macro, placeholder, path,
/// or quote a judge would have to guess at.
fn is_package_name_shape(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '~' | '^'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named_names(conf: &BaselibsConf) -> Vec<&str> {
        conf.named.iter().map(|named| named.name.as_str()).collect()
    }

    #[test]
    fn naming_bare_package_and_prefixed_forms() {
        let conf = parse_baselibs_conf(
            "# comment\n\nlibfoo1\npackage libbar2\narch i586 targettype 32bit targetarch x86_64 package libbaz3\ntargettype 32bit libqux4\n  libindented5\n",
        );
        assert_eq!(
            named_names(&conf),
            ["libfoo1", "libbar2", "libbaz3", "libqux4", "libindented5"]
        );
        let baz = &conf.named[2];
        assert_eq!(baz.prefixes.arch.as_deref(), Some("i586"));
        assert_eq!(baz.prefixes.targettype.as_deref(), Some("32bit"));
        assert_eq!(baz.prefixes.targetarch.as_deref(), Some("x86_64"));
        assert!(baz.prefixes.matches("i586", &("x86_64", "32bit")));
        assert!(!baz.prefixes.matches("ppc", &("x86_64", "32bit")));
        assert!(!baz.prefixes.matches("i586", &("ppc64", "32bit")));
        assert!(conf.unrecognised.is_empty(), "{conf:?}");
    }

    #[test]
    fn naming_dedupes_identical_bare_and_package_forms() {
        // An identical naming is one entry whichever form
        // spells it: bare, `package <name>`, or prefixed.
        // A different prefix narrowing is a different
        // naming and stays.
        let conf = parse_baselibs_conf(
            "libfoo1\nlibfoo1\npackage libfoo1\npackage libbar2\nlibbar2\narch i586 libfoo1\narch i586 package libfoo1\n",
        );
        assert_eq!(named_names(&conf), ["libfoo1", "libbar2", "libfoo1"]);
        assert_eq!(conf.named[2].prefixes.arch.as_deref(), Some("i586"));
        let conf = parse_baselibs_deb_conf("libfoo1.2\npackage libfoo1.2\nlibfoo1.2\n");
        assert_eq!(named_names(&conf), ["libfoo1.2"]);
    }

    #[test]
    fn prefixes_strip_once_in_stock_order() {
        // Repeated and out-of-order prefixes stay in the
        // line and make it unrecognised; a substitution
        // value is unmodelled; prefixes alone name nothing
        // and are recorded unrecognised, never dropped.
        let conf = parse_baselibs_conf(
            "arch i586 arch ppc package libfoo1\ntargettype 32bit arch i586 package libbar2\narch <targettype> package libbaz3\narch i586\n",
        );
        assert!(conf.named.is_empty(), "{conf:?}");
        assert_eq!(conf.unrecognised.len(), 4, "{conf:?}");
        assert_eq!(conf.unrecognised[3].line, "arch i586");
        assert!(
            conf.unrecognised
                .iter()
                .all(|line| line.section == BaselibsSection::All)
        );
    }

    #[test]
    fn block_sections_and_regex_and_dotted() {
        let conf = parse_baselibs_conf(
            "block!\nlibfoo1\ntargettype 32bit block!\npackage /lib.*/\nblock!\nlib.dotted\nblock!\n",
        );
        assert_eq!(named_names(&conf), ["libfoo1"]);
        assert_eq!(conf.blocked.len(), 4);
        assert_eq!(conf.blocked[0].section, BaselibsSection::All);
        assert_eq!(
            conf.blocked[1].section,
            BaselibsSection::Named("libfoo1".to_string())
        );
        assert_eq!(
            conf.blocked[1].prefixes.targettype.as_deref(),
            Some("32bit")
        );
        assert_eq!(
            conf.blocked[2].section,
            BaselibsSection::Regex("/lib.*/".to_string())
        );
        assert_eq!(conf.blocked[3].section, BaselibsSection::Inert);
    }

    #[test]
    fn target_declarations() {
        let conf = parse_baselibs_conf(
            "targets x86_64:32bit ppc64\narch i586 targets x86_64:32bit ppc64:32bit\ntargets\narch <arch> targets x86_64\n",
        );
        assert_eq!(
            conf.targets,
            [
                BaselibsTarget {
                    source: None,
                    target_arch: "x86_64".to_string(),
                    target_type: "32bit".to_string(),
                },
                BaselibsTarget {
                    source: None,
                    target_arch: "ppc64".to_string(),
                    target_type: String::new(),
                },
                BaselibsTarget {
                    source: Some("i586".to_string()),
                    target_arch: "x86_64".to_string(),
                    target_type: "32bit".to_string(),
                },
                BaselibsTarget {
                    source: Some("i586".to_string()),
                    target_arch: "ppc64".to_string(),
                    target_type: "32bit".to_string(),
                },
            ]
        );
        // A bare `targets` line is a package naming, not a
        // declaration: the bare-name form collects it first.
        assert_eq!(named_names(&conf), ["targets"]);
        assert_eq!(conf.unrecognised.len(), 1, "{conf:?}");
    }

    #[test]
    fn directives_and_shaping_keep_section_order_and_value_spacing() {
        let conf = parse_baselibs_conf(
            "requires \"libfoo1 = <version>\"\nlibfoo1\n  provides  \"libfoo1-<targettype>  =  <version>\"\narch i586 post \"/sbin/ldconfig\"\nautoreqprov off\n+/usr/lib/libfoo.so.*\ntargettype 32bit -/usr/lib/libbar.so.*\nprefix /opt/demo\npackage /lib.*/\nconfig +/etc/foo.conf\n",
        );
        assert_eq!(conf.directives.len(), 4);
        assert_eq!(conf.directives[0].section, BaselibsSection::All);
        assert_eq!(conf.directives[0].kind, BaselibsDirectiveKind::Requires);
        assert_eq!(conf.directives[1].kind, BaselibsDirectiveKind::Provides);
        assert_eq!(
            conf.directives[1].value,
            "\"libfoo1-<targettype>  =  <version>\""
        );
        assert_eq!(conf.directives[2].kind, BaselibsDirectiveKind::Post);
        assert_eq!(conf.directives[2].prefixes.arch.as_deref(), Some("i586"));
        assert_eq!(conf.directives[3].kind, BaselibsDirectiveKind::AutoreqProv);
        assert_eq!(conf.shaping.len(), 4);
        assert_eq!(conf.shaping[0].kind, BaselibsShapingKind::Baselib);
        assert_eq!(conf.shaping[0].value, "+/usr/lib/libfoo.so.*");
        assert_eq!(conf.shaping[1].kind, BaselibsShapingKind::Baselib);
        assert_eq!(conf.shaping[1].value, "-/usr/lib/libbar.so.*");
        assert_eq!(
            conf.shaping[1].prefixes.targettype.as_deref(),
            Some("32bit")
        );
        assert_eq!(conf.shaping[2].kind, BaselibsShapingKind::Prefix);
        assert_eq!(conf.shaping[2].value, "/opt/demo");
        assert_eq!(conf.shaping[3].kind, BaselibsShapingKind::Config);
        assert!(conf.shaping[3].regex_seen);
        assert!(!conf.shaping[0].regex_seen);
        // One shared file order across both line kinds.
        let mut orders: Vec<usize> = conf
            .directives
            .iter()
            .map(|directive| directive.order)
            .chain(conf.shaping.iter().map(|shaping| shaping.order))
            .collect();
        orders.sort_unstable();
        assert_eq!(orders, [0, 1, 2, 3, 4, 5, 6, 7]);
        let conf = parse_baselibs_conf("libfoo1\nblock!\nrequires \"x\"\n");
        assert_eq!(conf.blocked[0].order, 0);
        assert_eq!(conf.directives[0].order, 1);
        assert!(conf.unrecognised.is_empty(), "{conf:?}");
    }

    #[test]
    fn directive_and_shaping_kind_words_round_trip() {
        for (word, kind) in [
            ("provides", BaselibsDirectiveKind::Provides),
            ("prereq", BaselibsDirectiveKind::Prereq),
            ("requires", BaselibsDirectiveKind::Requires),
            ("recommends", BaselibsDirectiveKind::Recommends),
            ("supplements", BaselibsDirectiveKind::Supplements),
            ("suggests", BaselibsDirectiveKind::Suggests),
            ("obsoletes", BaselibsDirectiveKind::Obsoletes),
            ("conflicts", BaselibsDirectiveKind::Conflicts),
            ("pre", BaselibsDirectiveKind::Pre),
            ("prein", BaselibsDirectiveKind::PreIn),
            ("post", BaselibsDirectiveKind::Post),
            ("postin", BaselibsDirectiveKind::PostIn),
            ("preun", BaselibsDirectiveKind::PreUn),
            ("postun", BaselibsDirectiveKind::PostUn),
            ("autoreqprov", BaselibsDirectiveKind::AutoreqProv),
        ] {
            assert_eq!(kind.as_str(), word);
            let conf = parse_baselibs_conf(&format!("libfoo1\n{word} \"x\"\n"));
            assert_eq!(conf.directives[0].kind, kind, "{word}");
        }
        for (word, kind) in [
            ("extension", BaselibsShapingKind::Extension),
            ("prefix", BaselibsShapingKind::Prefix),
            ("configdir", BaselibsShapingKind::ConfigDir),
            ("targetname", BaselibsShapingKind::TargetName),
            ("legacyversion", BaselibsShapingKind::LegacyVersion),
            ("baselib", BaselibsShapingKind::Baselib),
            ("config", BaselibsShapingKind::Config),
        ] {
            assert_eq!(kind.as_str(), word);
            let conf = parse_baselibs_conf(&format!("libfoo1\n{word} x\n"));
            assert_eq!(conf.shaping[0].kind, kind, "{word}");
        }
    }

    #[test]
    fn deb_conf_names_dotted_packages() {
        // The deb collection charset names dotted packages
        // the rpm grammar collects into an inert section;
        // everything else parses the same.
        let text = "libfoo1.2\npackage libbar3.4\nblock!\n";
        let conf = parse_baselibs_deb_conf(text);
        assert_eq!(named_names(&conf), ["libfoo1.2", "libbar3.4"]);
        assert_eq!(
            conf.blocked[0].section,
            BaselibsSection::Named("libbar3.4".to_string())
        );
        let conf = parse_baselibs_conf(text);
        assert!(conf.named.is_empty(), "{conf:?}");
        assert_eq!(conf.blocked[0].section, BaselibsSection::Inert);
    }

    #[test]
    fn unrecognised_lines_keep_their_section() {
        let conf = parse_baselibs_conf("frobnicate the thing\nlibfoo1\nfrobnicate again\n");
        assert_eq!(conf.unrecognised.len(), 2);
        assert_eq!(conf.unrecognised[0].section, BaselibsSection::All);
        assert_eq!(
            conf.unrecognised[1].section,
            BaselibsSection::Named("libfoo1".to_string())
        );
        assert_eq!(conf.unrecognised[1].line, "frobnicate again");
    }

    fn references(text: &str) -> Vec<BaselibsReferenceLine> {
        baselibs_package_references(text)
    }

    fn reference(line: usize, name: &str) -> BaselibsReferenceLine {
        BaselibsReferenceLine::Reference(BaselibsPackageReference {
            line,
            name: name.to_string(),
        })
    }

    #[test]
    fn references_bare_plus_and_package_segments() {
        assert_eq!(
            references(
                "# 32-bit libraries\narch i586 x86_64\narch aarch64 armv7hl\narch aarch64 armv6hl\ntargettype 32bit\ntargetarch x86_64\ntargetname <name>-<targettype>\nlibfoo1\n\t+/etc/foo.conf\n\trequires \"libfoo1-<targettype> = <version>\"\n+libbar2 # trailing\narch ppc package libfoo1 package libbaz3\nlib.dotted\n"
            ),
            [
                reference(8, "libfoo1"),
                reference(11, "libbar2"),
                reference(12, "libfoo1"),
                reference(12, "libbaz3"),
                reference(13, "lib.dotted"),
            ]
        );
    }

    #[test]
    fn references_targetname_and_targets_configuration() {
        // A `targetname` template and a `targets`
        // declaration are header configuration: silent, with
        // any `package` segment still judged and only a
        // genuinely extra token before `package` unjudged.
        // A bare `targets` word alone is a naming.
        fn unjudged(line: usize) -> BaselibsReferenceLine {
            BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
                line,
                reason: BaselibsUnjudgedReason::MultiTokenLine,
            })
        }
        assert_eq!(
            references(
                "targetname <name>-<targettype> package libfoo1\ntargetname <name>-<targettype> extra package libfoo2\ntargets x86_64:32bit ppc64\n  targets x86_64\narch i586 targets x86_64 package libfoo3\ntargets x86_64 package libfoo4\ntargets\narch aarch64 armv7hl\narch aarch64 armv6hl\n"
            ),
            [
                reference(1, "libfoo1"),
                reference(2, "libfoo2"),
                unjudged(2),
                reference(5, "libfoo3"),
                reference(6, "libfoo4"),
                reference(7, "targets"),
            ]
        );
    }

    #[test]
    fn references_bom_first_line_is_judged() {
        assert_eq!(
            references("\u{feff}libgone\nlibfoo1\n"),
            [reference(1, "libgone"), reference(2, "libfoo1")]
        );
    }

    #[test]
    fn prefixes_alone_unrecognised_in_both_entry_points() {
        // A prefixes-alone line names nothing and narrows
        // nothing: recorded unrecognised with its section in
        // both grammars, so a consumer refusal layer sees it
        // instead of the following naming applying unnarrowed
        // in silence.
        let text = "arch i586\ntargettype 32bit\ntargetarch x86_64\narch i586 targettype 32bit targetarch x86_64\nlibfoo1\narch ppc\n";
        for conf in [parse_baselibs_conf(text), parse_baselibs_deb_conf(text)] {
            assert_eq!(named_names(&conf), ["libfoo1"], "{conf:?}");
            assert_eq!(conf.unrecognised.len(), 5, "{conf:?}");
            assert!(
                conf.unrecognised[..4]
                    .iter()
                    .all(|line| line.section == BaselibsSection::All),
                "{conf:?}"
            );
            assert_eq!(
                conf.unrecognised[4].section,
                BaselibsSection::Named("libfoo1".to_string())
            );
            assert_eq!(conf.unrecognised[4].line, "arch ppc");
        }
    }

    #[test]
    fn directive_word_alone_is_a_naming_in_both_entry_points() {
        // Bare-name collection runs before directive
        // reading in both grammars, as in the parsers this
        // module lifts: a directive or shaping word alone
        // (no value) is a naming and switches the section,
        // deb included; the word only directs with a value.
        let text = "requires\nconfig\nautoreqprov\nextension\narch i586 requires\nblock!\n";
        for conf in [parse_baselibs_conf(text), parse_baselibs_deb_conf(text)] {
            assert_eq!(
                named_names(&conf),
                ["requires", "config", "autoreqprov", "extension", "requires"],
                "{conf:?}"
            );
            assert_eq!(
                conf.blocked[0].section,
                BaselibsSection::Named("requires".to_string())
            );
            assert!(conf.directives.is_empty(), "{conf:?}");
            assert!(conf.shaping.is_empty(), "{conf:?}");
            assert!(conf.unrecognised.is_empty(), "{conf:?}");
        }
    }

    #[test]
    fn bom_and_trailing_comment_are_canonicalised() {
        // Both surfaces strip one leading BOM and a
        // trailing comment, so an annotated naming names
        // instead of refusing; a `#` inside a quoted
        // directive value is value, not comment.
        let conf = parse_baselibs_conf(
            "\u{feff}libfoo1\nlibbar2 # note\narch i586 libbaz3 # note\npost \"echo # hi\"\npost 'echo # hi'\n",
        );
        assert_eq!(named_names(&conf), ["libfoo1", "libbar2", "libbaz3"]);
        assert_eq!(conf.directives[0].value, "\"echo # hi\"");
        assert_eq!(conf.directives[1].value, "'echo # hi'");
        assert!(conf.unrecognised.is_empty(), "{conf:?}");
        let conf = parse_baselibs_deb_conf("\u{feff}libfoo1.2 # note\n");
        assert_eq!(named_names(&conf), ["libfoo1.2"]);
    }

    #[test]
    fn references_prefixed_bare_package_and_indented_naming() {
        // Every naming form the directive grammar models is
        // judged: prefixed bare, the `package` form, and
        // indented naming. Header configuration naming no
        // package stays silent: prefixes alone, the
        // `arch <src> <dst>` pair, the `targetname`
        // template, and target declarations bare,
        // indented, or arch-prefixed; the `targets` word
        // alone is a bare naming. Indented directives,
        // filters, and `block!` name no built package and
        // stay silent.
        assert_eq!(
            references(
                "arch i586 libgone1\ntargettype 32bit libgone2\ntargetarch x86_64 libgone3\narch i586 targettype 32bit targetarch x86_64 libgone4\narch i586 x86_64\ntargettype 32bit\narch i586\ntargetname <name>-<targettype>\npackage libgone5\n  libgone6\n  package libgone7\n  arch i586 libgone8\n\trequires \"libfoo1 = <version>\"\n\t+/etc/foo.conf\n  block!\narch i586 requires \"libfoo1 = <version>\"\narch i586 block!\narch i586 targets x86_64:32bit\narch i586 +/etc/foo.conf\ntargettype 32bit -/usr/lib/libfoo.so.*\ntargets x86_64:32bit ppc64\n  targets x86_64\ntargets\n"
            ),
            [
                reference(1, "libgone1"),
                reference(2, "libgone2"),
                reference(3, "libgone3"),
                reference(4, "libgone4"),
                reference(9, "libgone5"),
                reference(10, "libgone6"),
                reference(11, "libgone7"),
                reference(12, "libgone8"),
                reference(23, "targets"),
            ]
        );
    }

    #[test]
    fn references_unjudged_prefix_and_indented_shapes() {
        // Shapes around the prefixes that name no plain
        // package are unjudged, never silently passed: a
        // bare name with a tail, out-of-order or repeated
        // prefixes (the package segment is still judged), a
        // regex package form, indented junk, and a prefix
        // keyword alone, which the directive grammar reads
        // as a naming and this grammar judges as one.
        fn unjudged(line: usize, reason: BaselibsUnjudgedReason) -> BaselibsReferenceLine {
            BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine { line, reason })
        }
        assert_eq!(
            references(
                "arch i586 libgone tail\ntargettype 32bit arch i586 libgone\narch i586 arch ppc package libfoo1\npackage /lib.*/\n  frobnicate the thing\n  libfoo-<targettype>\narch\narch <arch> libgone\n"
            ),
            [
                unjudged(1, BaselibsUnjudgedReason::MultiTokenLine),
                unjudged(2, BaselibsUnjudgedReason::MultiTokenLine),
                reference(3, "libfoo1"),
                unjudged(3, BaselibsUnjudgedReason::MultiTokenLine),
                unjudged(4, BaselibsUnjudgedReason::PackageSegmentNamesNoPlainPackage),
                unjudged(5, BaselibsUnjudgedReason::MultiTokenLine),
                unjudged(
                    6,
                    BaselibsUnjudgedReason::NotPlainPackageName("libfoo-<targettype>".to_string())
                ),
                reference(7, "arch"),
                unjudged(8, BaselibsUnjudgedReason::MultiTokenLine),
            ]
        );
    }

    #[test]
    fn references_unjudged_shapes_carry_reasons() {
        assert_eq!(
            references(
                "libfoo-<targettype>\nrequires \"libfoo1 = <version>\"\n-excluded\narch ppc package <name>\narch ppc package libfoo1 tail\n"
            ),
            [
                BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
                    line: 1,
                    reason: BaselibsUnjudgedReason::NotPlainPackageName(
                        "libfoo-<targettype>".to_string()
                    ),
                }),
                BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
                    line: 2,
                    reason: BaselibsUnjudgedReason::MultiTokenLine,
                }),
                BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
                    line: 3,
                    reason: BaselibsUnjudgedReason::NotPlainPackageName("-excluded".to_string()),
                }),
                BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
                    line: 4,
                    reason: BaselibsUnjudgedReason::PackageSegmentNamesNoPlainPackage,
                }),
                reference(5, "libfoo1"),
                BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
                    line: 5,
                    reason: BaselibsUnjudgedReason::TokensAfterPackageSegment,
                }),
            ]
        );
    }
    #[test]
    fn targets_declaration_refuses_placeholder_and_malformed_targets() {
        // A malformed target or source arch is
        // unrecognised, never a definite target with an
        // empty or comma-bearing type: empty type,
        // multi-colon with or without a comma, a comma
        // list stock does not split, placeholder and
        // path-shaped tokens, and a source arch carrying
        // a colon, comma, or placeholder. One malformed
        // token refuses the whole declaration.
        for line in [
            "targets <targetarch>",
            "targets :32bit",
            "targets i686:a:b",
            "targets i686:",
            "targets i686:a:b,c",
            "targets i686:32bit,ppc64:32bit",
            "targets i686,ppc64",
            "targets x86_64:32bit i686:",
            "targets /x86_64",
            "targets x86_64/32bit",
            "arch foo:bar targets x86_64",
            "arch foo,bar targets x86_64",
            "arch <arch> targets x86_64",
            "arch i586 targets x86_64:",
        ] {
            for conf in [
                parse_baselibs_conf(&format!("{line}\n")),
                parse_baselibs_deb_conf(&format!("{line}\n")),
            ] {
                assert!(conf.targets.is_empty(), "{line}: {conf:?}");
                assert_eq!(conf.unrecognised.len(), 1, "{line}: {conf:?}");
            }
        }
        // The reference grammar reports a malformed
        // declaration unjudged instead of passing it as
        // silent header configuration, and still judges a
        // package segment it carries.
        assert_eq!(
            references(
                "targets i686:\narch foo,bar targets x86_64\ntargets x86_64:32bit\narch i586 targets x86_64:32bit\ntargets i686:a:b,c package libfoo1\n"
            ),
            [
                BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
                    line: 1,
                    reason: BaselibsUnjudgedReason::MultiTokenLine,
                }),
                BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
                    line: 2,
                    reason: BaselibsUnjudgedReason::MultiTokenLine,
                }),
                reference(5, "libfoo1"),
                BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
                    line: 5,
                    reason: BaselibsUnjudgedReason::MultiTokenLine,
                }),
            ]
        );
        assert_eq!(
            references(
                "arch i586 targets i686:
  targets i686:a:b,c
"
            ),
            [
                BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
                    line: 1,
                    reason: BaselibsUnjudgedReason::MultiTokenLine,
                }),
                BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
                    line: 2,
                    reason: BaselibsUnjudgedReason::MultiTokenLine,
                }),
            ]
        );
        // A malformed prefix value narrows nothing
        // definite either.
        for line in [
            "arch foo:bar package libfoo1",
            "arch foo,bar libfoo1",
            "targettype 32bit:extra package libfoo1",
            "targetarch x86_64,ppc64 package libfoo1",
        ] {
            let conf = parse_baselibs_conf(&format!("{line}\n"));
            assert!(conf.named.is_empty(), "{line}: {conf:?}");
            assert_eq!(conf.unrecognised.len(), 1, "{line}: {conf:?}");
        }
        let conf = parse_baselibs_conf(
            "libfoo1\nlibfoo1\narch x86_64 package libfoo1\narch x86_64 package libfoo1\n",
        );
        assert_eq!(conf.named.len(), 2);
    }
}
