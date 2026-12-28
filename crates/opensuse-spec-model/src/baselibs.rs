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
//!   grammar the source check judges — unindented package
//!   names and `package <name>` segments of configuration
//!   directives, with lines that name no plain package
//!   reported unjudged with their reason instead of passing
//!   silently. Whether a reference is stale, and what an
//!   unjudged line means for a submission, is consumer
//!   policy.
//!
//! The surfaces deliberately differ where the tools they
//! model differ: `mkbaselibs` trims indentation and, for
//! rpm, collects dotted names into an inert section (the
//! deb collection charset names them), while the
//! reference grammar treats indented lines as directives
//! for the package above them and judges dotted names as
//! references. No surface is an approximation of another.

/// The `arch`/`targettype`/`targetarch` prefixes narrowing
/// one config line, stripped once each in that order with
/// one exact value each, as `mkbaselibs` strips them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
    let mut conf = BaselibsConf::default();
    // The package section a line sits in: the last naming
    // line seen, as stock tracks the current package.
    let mut section = BaselibsSection::All;
    let mut section_prefixes = BaselibsPrefixes::default();
    let mut order = 0usize;
    let mut regex_seen = false;
    for line in text.lines() {
        let line = line.trim();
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
            conf.named.push(BaselibsNamed {
                name: line.to_owned(),
                prefixes: BaselibsPrefixes::default(),
            });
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
            if start == tokens.len() || source.as_deref().is_some_and(|arch| arch.contains('<')) {
                conf.unrecognised.push(BaselibsUnrecognised {
                    section: section.clone(),
                    line: line.to_owned(),
                });
                continue;
            }
            // Stock splits the target list on whitespace
            // only; a comma stays part of the one target
            // token.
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
        // (`<targettype>`) is likewise unmodelled. A line of
        // prefixes alone names nothing.
        let mut prefixes = BaselibsPrefixes::default();
        let mut unmodelled_prefix = false;
        for kind in ["arch", "targettype", "targetarch"] {
            if tokens.len() >= 2 && tokens[0] == kind {
                if tokens[1].contains('<') {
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
            if !conf.named.contains(&named) {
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
    /// A multi-token line outside the
    /// `arch`/`targettype`/`targetarch`/`targetname`
    /// directives.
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
/// reported unjudged. The judged shapes are the plausible
/// ones: an unindented package name (a leading `+`
/// allowed), and every `package <name>` segment of an
/// `arch`/`targetarch`/`targettype`/`targetname`
/// directive. Comments and blank lines are ignored;
/// indented lines are directives for the package above
/// them and name no built package; the configuration
/// directives themselves are not references. Anything
/// else unindented — a multi-token line, a placeholder or
/// macro name — is unjudged with its line, never silently
/// passed and never guessed at.
pub fn baselibs_package_references(text: &str) -> Vec<BaselibsReferenceLine> {
    // A single initial UTF-8 BOM is an encoding marker,
    // not part of the first line.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line_no = index + 1;
        // An indented line is a directive for the package
        // named above it; it references no built package
        // itself.
        if line.starts_with(char::is_whitespace) {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // A trailing comment is not part of the reference:
        // a package name carries no `#`.
        let code = match trimmed.find(" #") {
            Some(at) => trimmed[..at].trim_end(),
            None => trimmed,
        };
        let tokens: Vec<&str> = code.split_whitespace().collect();
        let Some(first) = tokens.first() else {
            continue;
        };
        if matches!(*first, "arch" | "targettype" | "targetarch" | "targetname") {
            // Configuration, not a reference — except every
            // `package <name>` segment, each naming a
            // package the directive configures; a second
            // segment is judged like the first, never
            // silently passed behind it.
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
                    _ => lines.push(BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
                        line: line_no,
                        reason: BaselibsUnjudgedReason::PackageSegmentNamesNoPlainPackage,
                    })),
                }
            }
            // A bare token after the first segment belongs
            // to no segment and is no configuration this
            // grammar judges: report the line unjudged
            // rather than pass the tail silently; the
            // segments above are still judged.
            if let Some(first) = first_segment
                && covered[first..].iter().any(|covered| !covered)
            {
                lines.push(BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
                    line: line_no,
                    reason: BaselibsUnjudgedReason::TokensAfterPackageSegment,
                }));
            }
            continue;
        }
        if tokens.len() == 1 {
            let name = first.strip_prefix('+').unwrap_or(first);
            if is_package_name_shape(name) {
                lines.push(BaselibsReferenceLine::Reference(BaselibsPackageReference {
                    line: line_no,
                    name: name.to_string(),
                }));
            } else {
                lines.push(BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
                    line: line_no,
                    reason: BaselibsUnjudgedReason::NotPlainPackageName((*first).to_string()),
                }));
            }
        } else {
            lines.push(BaselibsReferenceLine::Unjudged(BaselibsUnjudgedLine {
                line: line_no,
                reason: BaselibsUnjudgedReason::MultiTokenLine,
            }));
        }
    }
    lines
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
    fn naming_dedupes_prefixed_but_not_bare() {
        // Stock collection parity: the bare early form
        // pushes every time, the package/prefixed form
        // dedupes an identical naming.
        let conf = parse_baselibs_conf("libfoo1\nlibfoo1\npackage libbar2\npackage libbar2\n");
        assert_eq!(named_names(&conf), ["libfoo1", "libfoo1", "libbar2"]);
    }

    #[test]
    fn prefixes_strip_once_in_stock_order() {
        // Repeated and out-of-order prefixes stay in the
        // line and make it unrecognised; a substitution
        // value is unmodelled; prefixes alone name nothing.
        let conf = parse_baselibs_conf(
            "arch i586 arch ppc package libfoo1\ntargettype 32bit arch i586 package libbar2\narch <targettype> package libbaz3\narch i586\n",
        );
        assert!(conf.named.is_empty(), "{conf:?}");
        assert_eq!(conf.unrecognised.len(), 3, "{conf:?}");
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
            "targets x86_64:32bit ppc64\narch i586 targets x86_64:32bit,ppc64:32bit\ntargets\narch <arch> targets x86_64\n",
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
                    target_type: "32bit,ppc64:32bit".to_string(),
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
                "# 32-bit libraries\narch i586 x86_64\ntargettype 32bit\ntargetarch x86_64\ntargetname <name>-<targettype>\nlibfoo1\n\t+/etc/foo.conf\n\trequires \"libfoo1-<targettype> = <version>\"\n+libbar2 # trailing\narch ppc package libfoo1 package libbaz3\nlib.dotted\n"
            ),
            [
                reference(6, "libfoo1"),
                reference(9, "libbar2"),
                reference(10, "libfoo1"),
                reference(10, "libbaz3"),
                reference(11, "lib.dotted"),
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
}
