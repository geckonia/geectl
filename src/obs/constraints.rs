//! Typed `_constraints` model: the plausible OBS build-constraints
//! shapes parsed and rendered as values, so no raw XML document
//! crosses the public API. Unknown elements, attributes, units, or
//! mixed content refuse fail-closed instead of passing through
//! unjudged.

use crate::error::{ErrorKind, GeectlError};
use crate::xml::xml_escape;

/// A size constraint value with its unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConstraintSize {
    /// The amount, in `unit`.
    pub amount: u64,
    /// The unit the amount is expressed in.
    pub unit: ConstraintSizeUnit,
}

/// Units a size constraint may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConstraintSizeUnit {
    /// Bytes (`B`).
    Bytes,
    /// Kilobytes (`K`).
    Kilobytes,
    /// Megabytes (`M`).
    Megabytes,
    /// Gigabytes (`G`).
    Gigabytes,
    /// Terabytes (`T`).
    Terabytes,
}

impl ConstraintSizeUnit {
    fn as_str(self) -> &'static str {
        match self {
            Self::Bytes => "B",
            Self::Kilobytes => "K",
            Self::Megabytes => "M",
            Self::Gigabytes => "G",
            Self::Terabytes => "T",
        }
    }
}

/// One required (or excluded) CPU flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuFlagConstraint {
    /// The flag name, as `/proc/cpuinfo` spells it.
    pub flag: String,
    /// True when workers carrying the flag are excluded.
    pub exclude: bool,
}

/// The `<hardware>` block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HardwareConstraints {
    /// Required/excluded CPU flags.
    pub cpu_flags: Vec<CpuFlagConstraint>,
    /// Minimum processor count.
    pub processors: Option<u64>,
    /// Minimum parallel jobs.
    pub jobs: Option<u64>,
    /// Minimum free disk size.
    pub disk: Option<ConstraintSize>,
    /// Minimum memory size including swap.
    pub memory: Option<ConstraintSize>,
    /// Minimum physical memory size excluding swap.
    pub physical_memory: Option<ConstraintSize>,
}

/// The `<linux>` block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinuxConstraints {
    /// Minimum kernel version, dotted numeric.
    pub version_min: Option<String>,
    /// Maximum kernel version, dotted numeric.
    pub version_max: Option<String>,
    /// Kernel flavor name.
    pub flavor: Option<String>,
}

/// Conditions scoping an `<overwrite>` block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConstraintConditions {
    /// Architectures the overwrite applies to.
    pub arch: Vec<String>,
    /// Packages the overwrite applies to.
    pub package: Vec<String>,
    /// Repositories the overwrite applies to.
    pub repository: Vec<String>,
}

/// One block of a constraints document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstraintBlock {
    /// A `<hardware>` block.
    Hardware(HardwareConstraints),
    /// A `<hostlabel>` requirement or exclusion.
    HostLabel {
        /// The label.
        label: String,
        /// True when workers carrying the label are excluded.
        exclude: bool,
    },
    /// A `<sandbox>` requirement or exclusion.
    Sandbox {
        /// The sandbox type.
        sandbox: String,
        /// True when workers of this sandbox type are excluded.
        exclude: bool,
    },
    /// A `<linux>` block.
    Linux(LinuxConstraints),
    /// An `<overwrite>` block: scoped replacements.
    Overwrite {
        /// The scope.
        conditions: ConstraintConditions,
        /// The scoped blocks; never another overwrite.
        blocks: Vec<ConstraintBlock>,
    },
}

/// A typed `_constraints` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildConstraints {
    /// The root `exclude` attribute, when present.
    pub exclude: Option<bool>,
    /// The document blocks, in order.
    pub blocks: Vec<ConstraintBlock>,
}

fn invalid(what: String) -> GeectlError {
    GeectlError::new(
        ErrorKind::InvalidInput,
        format!("invalid OBS constraints: {what}"),
    )
}

#[derive(Debug)]
struct Node {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<Node>,
    text: String,
}

impl Node {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn check_attrs(&self, allowed: &[&str]) -> Result<(), GeectlError> {
        for (key, _) in &self.attrs {
            if !allowed.contains(&key.as_str()) {
                return Err(invalid(format!(
                    "unexpected attribute {key:?} on <{}>",
                    self.name
                )));
            }
        }
        Ok(())
    }

    fn leaf_text(&self) -> Result<String, GeectlError> {
        if !self.children.is_empty() {
            return Err(invalid(format!("<{}> carries child elements", self.name)));
        }
        let text = self.text.trim();
        if text.is_empty() {
            return Err(invalid(format!("<{}> is empty", self.name)));
        }
        Ok(text.to_string())
    }

    fn no_text(&self) -> Result<(), GeectlError> {
        if self.text.trim().is_empty() {
            Ok(())
        } else {
            Err(invalid(format!(
                "<{}> carries text beside its children",
                self.name
            )))
        }
    }
}

fn parse_node(body: &str) -> Result<Node, GeectlError> {
    use quick_xml::events::Event;

    let mut reader = quick_xml::Reader::from_str(body);
    reader.config_mut().check_end_names = true;
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    let mut seen_any_event = false;
    loop {
        match reader.read_event() {
            Ok(Event::Start(start)) => {
                seen_any_event = true;
                stack.push(node_from(&start)?);
            }
            Ok(Event::Empty(start)) => {
                seen_any_event = true;
                push_node(&mut stack, &mut root, node_from(&start)?)?;
            }
            Ok(Event::End(_)) => {
                let node = stack
                    .pop()
                    .ok_or_else(|| invalid("close tag without an open element".to_string()))?;
                push_node(&mut stack, &mut root, node)?;
            }
            Ok(Event::Text(text)) => {
                seen_any_event = true;
                let unescaped = text.xml10_content();
                match stack.last_mut() {
                    Some(node) => node.text.push_str(&unescaped),
                    None if unescaped.trim().is_empty() => {}
                    None => return Err(invalid("text outside the root element".to_string())),
                }
            }
            Ok(Event::Decl(_)) => {
                if seen_any_event || !stack.is_empty() || root.is_some() {
                    return Err(invalid(
                        "XML declaration outside the document start".to_string(),
                    ));
                }
                seen_any_event = true;
            }
            Ok(Event::Comment(_)) => seen_any_event = true,
            Ok(Event::Eof) => break,
            Ok(_) => return Err(invalid("unsupported XML construct".to_string())),
            Err(err) => return Err(invalid(format!("malformed XML: {err}"))),
        }
    }
    if !stack.is_empty() {
        return Err(invalid("unterminated element".to_string()));
    }
    root.ok_or_else(|| invalid("empty document".to_string()))
}

fn node_from(start: &quick_xml::events::BytesStart<'_>) -> Result<Node, GeectlError> {
    let name = start.name().as_ref().to_string();
    let mut attrs = Vec::new();
    for attr in start.attributes() {
        let attr = attr.map_err(|err| invalid(format!("bad attribute on <{name}>: {err}")))?;
        let key = attr.key.as_ref().to_string();
        if attrs.iter().any(|(seen, _)| seen == &key) {
            return Err(invalid(format!("duplicate attribute {key:?} on <{name}>")));
        }
        let value = attr
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .map_err(|err| invalid(format!("bad {key:?} value on <{name}>: {err}")))?
            .into_owned();
        attrs.push((key, value));
    }
    Ok(Node {
        name,
        attrs,
        children: Vec::new(),
        text: String::new(),
    })
}

fn push_node(stack: &mut [Node], root: &mut Option<Node>, node: Node) -> Result<(), GeectlError> {
    match stack.last_mut() {
        Some(parent) => {
            parent.children.push(node);
            Ok(())
        }
        None if root.is_none() => {
            *root = Some(node);
            Ok(())
        }
        None => Err(invalid("more than one root element".to_string())),
    }
}

fn exclude_attr(node: &Node) -> Result<bool, GeectlError> {
    node.check_attrs(&["exclude"])?;
    match node.attr("exclude") {
        None => Ok(false),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(other) => Err(invalid(format!(
            "exclude on <{}> is not true/false: {other:?}",
            node.name
        ))),
    }
}

fn token(node: &Node) -> Result<String, GeectlError> {
    let text = node.leaf_text()?;
    if text.chars().any(char::is_whitespace) {
        return Err(invalid(format!(
            "<{}> value carries whitespace: {text:?}",
            node.name
        )));
    }
    Ok(text)
}

fn count(node: &Node) -> Result<u64, GeectlError> {
    node.check_attrs(&[])?;
    let text = token(node)?;
    match text.parse::<u64>() {
        Ok(0) | Err(_) => Err(invalid(format!(
            "<{}> is not a positive count: {text:?}",
            node.name
        ))),
        Ok(value) => Ok(value),
    }
}

fn size(node: &Node) -> Result<ConstraintSize, GeectlError> {
    // <disk><size unit="G">25</size></disk>: the wrapper carries
    // exactly the size leaf.
    node.check_attrs(&[])?;
    node.no_text()?;
    let [leaf] = node.children.as_slice() else {
        return Err(invalid(format!(
            "<{}> carries {} children, expected one <size>",
            node.name,
            node.children.len()
        )));
    };
    if leaf.name != "size" {
        return Err(invalid(format!(
            "unexpected element <{}> in <{}>",
            leaf.name, node.name
        )));
    }
    leaf.check_attrs(&["unit"])?;
    if !leaf.children.is_empty() {
        return Err(invalid("<size> carries child elements".to_string()));
    }
    let unit = match leaf.attr("unit") {
        Some("B") => ConstraintSizeUnit::Bytes,
        Some("K") => ConstraintSizeUnit::Kilobytes,
        Some("M") => ConstraintSizeUnit::Megabytes,
        Some("G") => ConstraintSizeUnit::Gigabytes,
        Some("T") => ConstraintSizeUnit::Terabytes,
        Some(other) => {
            return Err(invalid(format!("unknown size unit {other:?}")));
        }
        None => return Err(invalid("<size> carries no unit".to_string())),
    };
    Ok(ConstraintSize {
        amount: count(&Node {
            name: leaf.name.clone(),
            attrs: Vec::new(),
            children: Vec::new(),
            text: leaf.text.clone(),
        })?,
        unit,
    })
}

fn set_once<T>(slot: &mut Option<T>, value: T, what: &str) -> Result<(), GeectlError> {
    if slot.replace(value).is_some() {
        return Err(invalid(format!("duplicate <{what}>")));
    }
    Ok(())
}

fn hardware(node: &Node) -> Result<HardwareConstraints, GeectlError> {
    node.check_attrs(&[])?;
    node.no_text()?;
    let mut out = HardwareConstraints::default();
    let mut seen_cpu = false;
    for child in &node.children {
        match child.name.as_str() {
            "cpu" => {
                if seen_cpu {
                    return Err(invalid("duplicate <cpu>".to_string()));
                }
                seen_cpu = true;
                child.check_attrs(&[])?;
                child.no_text()?;
                if child.children.is_empty() {
                    return Err(invalid("<cpu> carries no <flag>".to_string()));
                }
                for flag in &child.children {
                    if flag.name != "flag" {
                        return Err(invalid(format!(
                            "unexpected element <{}> in <cpu>",
                            flag.name
                        )));
                    }
                    out.cpu_flags.push(CpuFlagConstraint {
                        flag: token(flag)?,
                        exclude: exclude_attr(flag)?,
                    });
                }
            }
            "processors" => set_once(&mut out.processors, count(child)?, "processors")?,
            "jobs" => set_once(&mut out.jobs, count(child)?, "jobs")?,
            "disk" => set_once(&mut out.disk, size(child)?, "disk")?,
            "memory" => set_once(&mut out.memory, size(child)?, "memory")?,
            "physicalmemory" => set_once(&mut out.physical_memory, size(child)?, "physicalmemory")?,
            other => {
                return Err(invalid(format!(
                    "unexpected element <{other}> in <hardware>"
                )));
            }
        }
    }
    if out == HardwareConstraints::default() {
        return Err(invalid("<hardware> is empty".to_string()));
    }
    Ok(out)
}

fn linux(node: &Node) -> Result<LinuxConstraints, GeectlError> {
    node.check_attrs(&[])?;
    node.no_text()?;
    let mut out = LinuxConstraints::default();
    let mut seen_version = false;
    for child in &node.children {
        match child.name.as_str() {
            "version" => {
                if seen_version {
                    return Err(invalid("duplicate <version>".to_string()));
                }
                seen_version = true;
                child.check_attrs(&[])?;
                child.no_text()?;
                if child.children.is_empty() {
                    return Err(invalid("<version> is empty".to_string()));
                }
                for bound in &child.children {
                    let value = token(bound)?;
                    bound.check_attrs(&[])?;
                    if value.is_empty()
                        || !value.split('.').all(|part| {
                            !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())
                        })
                    {
                        return Err(invalid(format!(
                            "kernel version is not dotted numeric: {value:?}"
                        )));
                    }
                    match bound.name.as_str() {
                        "min" => set_once(&mut out.version_min, value, "min")?,
                        "max" => set_once(&mut out.version_max, value, "max")?,
                        other => {
                            return Err(invalid(format!(
                                "unexpected element <{other}> in <version>"
                            )));
                        }
                    }
                }
            }
            "flavor" => {
                child.check_attrs(&[])?;
                set_once(&mut out.flavor, token(child)?, "flavor")?;
            }
            other => {
                return Err(invalid(format!("unexpected element <{other}> in <linux>")));
            }
        }
    }
    if out == LinuxConstraints::default() {
        return Err(invalid("<linux> is empty".to_string()));
    }
    Ok(out)
}

fn conditions(node: &Node) -> Result<ConstraintConditions, GeectlError> {
    node.check_attrs(&[])?;
    node.no_text()?;
    let mut out = ConstraintConditions::default();
    for child in &node.children {
        child.check_attrs(&[])?;
        let value = token(child)?;
        match child.name.as_str() {
            "arch" => out.arch.push(value),
            "package" => out.package.push(value),
            "repository" => out.repository.push(value),
            other => {
                return Err(invalid(format!(
                    "unexpected element <{other}> in <conditions>"
                )));
            }
        }
    }
    if out == ConstraintConditions::default() {
        return Err(invalid("<conditions> is empty".to_string()));
    }
    Ok(out)
}

fn block(node: &Node, in_overwrite: bool) -> Result<ConstraintBlock, GeectlError> {
    match node.name.as_str() {
        "hardware" => Ok(ConstraintBlock::Hardware(hardware(node)?)),
        "hostlabel" => Ok(ConstraintBlock::HostLabel {
            label: token(node)?,
            exclude: exclude_attr(node)?,
        }),
        "sandbox" => Ok(ConstraintBlock::Sandbox {
            sandbox: token(node)?,
            exclude: exclude_attr(node)?,
        }),
        "linux" => Ok(ConstraintBlock::Linux(linux(node)?)),
        "overwrite" if !in_overwrite => {
            node.check_attrs(&[])?;
            node.no_text()?;
            let mut scoped: Option<ConstraintConditions> = None;
            let mut blocks = Vec::new();
            for child in &node.children {
                if child.name == "conditions" {
                    set_once(&mut scoped, conditions(child)?, "conditions")?;
                } else {
                    blocks.push(block(child, true)?);
                }
            }
            let Some(conditions) = scoped else {
                return Err(invalid("<overwrite> carries no <conditions>".to_string()));
            };
            if blocks.is_empty() {
                return Err(invalid("<overwrite> carries no blocks".to_string()));
            }
            Ok(ConstraintBlock::Overwrite { conditions, blocks })
        }
        other => Err(invalid(format!(
            "unexpected element <{other}> in <constraints>"
        ))),
    }
}

impl BuildConstraints {
    /// Parse a `_constraints` document. Plausible shapes only:
    /// unknown elements, attributes, or units, duplicate
    /// singletons, and empty blocks refuse fail-closed.
    pub fn parse(body: &str) -> Result<Self, GeectlError> {
        if body.trim().is_empty() {
            return Err(invalid("empty document".to_string()));
        }
        let root = parse_node(body)?;
        if root.name != "constraints" {
            return Err(invalid(format!(
                "root element is <{}>, expected <constraints>",
                root.name
            )));
        }
        root.no_text()?;
        let exclude = match root.attr("exclude") {
            None => None,
            Some(_) => Some(exclude_attr(&root)?),
        };
        root.check_attrs(&["exclude"])?;
        if root.children.is_empty() {
            return Err(invalid("<constraints> is empty".to_string()));
        }
        let blocks = root
            .children
            .iter()
            .map(|child| block(child, false))
            .collect::<Result<Vec<_>, _>>()?;
        let doc = Self { exclude, blocks };
        doc.validate()?;
        Ok(doc)
    }

    /// Judge a constructed document against the same invariants
    /// [`BuildConstraints::parse`] enforces: non-empty blocks, no
    /// duplicate singleton blocks, positive counts and sizes,
    /// whitespace-free tokens, no contradictory CPU flags, kernel
    /// version bounds in order, overwrite only at the top level
    /// with non-empty conditions and blocks. A value that fails
    /// here is never rendered or posted.
    pub fn validate(&self) -> Result<(), GeectlError> {
        validate_blocks(&self.blocks, false)
    }

    /// Render the document as `_constraints` XML, refusing a
    /// constructed value that [`BuildConstraints::validate`]
    /// rejects.
    pub fn to_xml(&self) -> Result<String, GeectlError> {
        self.validate()?;
        let mut out = String::from("<constraints");
        if let Some(exclude) = self.exclude {
            out.push_str(&format!(" exclude=\"{exclude}\""));
        }
        out.push('>');
        for block in &self.blocks {
            render_block(block, &mut out);
        }
        out.push_str("</constraints>");
        Ok(out)
    }
}

fn valid_token(value: &str, what: &str) -> Result<(), GeectlError> {
    if value.is_empty()
        || value.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '&' | '<' | '>' | '"' | '\'' | '\u{fffe}' | '\u{ffff}')
        })
    {
        return Err(invalid(format!("{what} is not a token: {value:?}")));
    }
    Ok(())
}

fn version_parts(value: &str) -> Result<Vec<u64>, GeectlError> {
    value
        .split('.')
        .map(|part| {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid(format!(
                    "kernel version is not dotted numeric: {value:?}"
                )));
            }
            part.parse::<u64>()
                .map_err(|_| invalid(format!("kernel version component too large: {value:?}")))
        })
        .collect()
}

fn validate_blocks(blocks: &[ConstraintBlock], in_overwrite: bool) -> Result<(), GeectlError> {
    if blocks.is_empty() {
        return Err(invalid("<constraints> is empty".to_string()));
    }
    let mut seen_hardware = false;
    let mut seen_linux = false;
    let mut seen_hostlabels: Vec<&str> = Vec::new();
    let mut seen_sandboxes: Vec<&str> = Vec::new();
    for block in blocks {
        match block {
            ConstraintBlock::Hardware(hw) => {
                if seen_hardware {
                    return Err(invalid("duplicate <hardware>".to_string()));
                }
                seen_hardware = true;
                if *hw == HardwareConstraints::default() {
                    return Err(invalid("<hardware> is empty".to_string()));
                }
                for flag in &hw.cpu_flags {
                    valid_token(&flag.flag, "<flag> value")?;
                    if hw
                        .cpu_flags
                        .iter()
                        .filter(|other| other.flag == flag.flag)
                        .count()
                        > 1
                    {
                        return Err(invalid(format!(
                            "duplicate or contradictory <flag> {:?}",
                            flag.flag
                        )));
                    }
                }
                for (what, count) in [("processors", hw.processors), ("jobs", hw.jobs)] {
                    if count == Some(0) {
                        return Err(invalid(format!("<{what}> is not a positive count")));
                    }
                }
                for (what, size) in [
                    ("disk", hw.disk),
                    ("memory", hw.memory),
                    ("physicalmemory", hw.physical_memory),
                ] {
                    if size.is_some_and(|size| size.amount == 0) {
                        return Err(invalid(format!("<{what}> size is not positive")));
                    }
                }
            }
            ConstraintBlock::HostLabel { label, .. } => {
                valid_token(label, "<hostlabel> value")?;
                if seen_hostlabels.contains(&label.as_str()) {
                    return Err(invalid(format!(
                        "duplicate or contradictory <hostlabel> {label:?}"
                    )));
                }
                seen_hostlabels.push(label);
            }
            ConstraintBlock::Sandbox { sandbox, .. } => {
                valid_token(sandbox, "<sandbox> value")?;
                if seen_sandboxes.contains(&sandbox.as_str()) {
                    return Err(invalid(format!(
                        "duplicate or contradictory <sandbox> {sandbox:?}"
                    )));
                }
                seen_sandboxes.push(sandbox);
            }
            ConstraintBlock::Linux(linux) => {
                if seen_linux {
                    return Err(invalid("duplicate <linux>".to_string()));
                }
                seen_linux = true;
                if *linux == LinuxConstraints::default() {
                    return Err(invalid("<linux> is empty".to_string()));
                }
                if let Some(flavor) = &linux.flavor {
                    valid_token(flavor, "<flavor> value")?;
                }
                let min = linux
                    .version_min
                    .as_deref()
                    .map(version_parts)
                    .transpose()?;
                let max = linux
                    .version_max
                    .as_deref()
                    .map(version_parts)
                    .transpose()?;
                if let (Some(min), Some(max)) = (min, max) {
                    let width = min.len().max(max.len());
                    let pad = |parts: &[u64]| {
                        let mut parts = parts.to_vec();
                        parts.resize(width, 0);
                        parts
                    };
                    if pad(&min) > pad(&max) {
                        return Err(invalid("kernel version <min> exceeds <max>".to_string()));
                    }
                }
            }
            ConstraintBlock::Overwrite { conditions, blocks } => {
                if in_overwrite {
                    return Err(invalid("nested <overwrite>".to_string()));
                }
                if *conditions == ConstraintConditions::default() {
                    return Err(invalid("<conditions> is empty".to_string()));
                }
                for (what, values) in [
                    ("<arch> value", &conditions.arch),
                    ("<package> value", &conditions.package),
                    ("<repository> value", &conditions.repository),
                ] {
                    for value in values {
                        valid_token(value, what)?;
                    }
                }
                validate_blocks(blocks, true)?;
            }
        }
    }
    Ok(())
}

fn render_size(name: &str, size: ConstraintSize, out: &mut String) {
    out.push_str(&format!(
        "<{name}><size unit=\"{}\">{}</size></{name}>",
        size.unit.as_str(),
        size.amount
    ));
}

fn render_block(block: &ConstraintBlock, out: &mut String) {
    match block {
        ConstraintBlock::Hardware(hw) => {
            out.push_str("<hardware>");
            if !hw.cpu_flags.is_empty() {
                out.push_str("<cpu>");
                for flag in &hw.cpu_flags {
                    if flag.exclude {
                        out.push_str("<flag exclude=\"true\">");
                    } else {
                        out.push_str("<flag>");
                    }
                    out.push_str(&xml_escape(&flag.flag));
                    out.push_str("</flag>");
                }
                out.push_str("</cpu>");
            }
            if let Some(value) = hw.processors {
                out.push_str(&format!("<processors>{value}</processors>"));
            }
            if let Some(value) = hw.jobs {
                out.push_str(&format!("<jobs>{value}</jobs>"));
            }
            if let Some(value) = hw.disk {
                render_size("disk", value, out);
            }
            if let Some(value) = hw.memory {
                render_size("memory", value, out);
            }
            if let Some(value) = hw.physical_memory {
                render_size("physicalmemory", value, out);
            }
            out.push_str("</hardware>");
        }
        ConstraintBlock::HostLabel { label, exclude } => {
            render_leaf("hostlabel", label, *exclude, out);
        }
        ConstraintBlock::Sandbox { sandbox, exclude } => {
            render_leaf("sandbox", sandbox, *exclude, out);
        }
        ConstraintBlock::Linux(linux) => {
            out.push_str("<linux>");
            if linux.version_min.is_some() || linux.version_max.is_some() {
                out.push_str("<version>");
                if let Some(value) = &linux.version_min {
                    out.push_str(&format!("<min>{}</min>", xml_escape(value)));
                }
                if let Some(value) = &linux.version_max {
                    out.push_str(&format!("<max>{}</max>", xml_escape(value)));
                }
                out.push_str("</version>");
            }
            if let Some(value) = &linux.flavor {
                out.push_str(&format!("<flavor>{}</flavor>", xml_escape(value)));
            }
            out.push_str("</linux>");
        }
        ConstraintBlock::Overwrite { conditions, blocks } => {
            out.push_str("<overwrite><conditions>");
            for (name, values) in [
                ("arch", &conditions.arch),
                ("package", &conditions.package),
                ("repository", &conditions.repository),
            ] {
                for value in values {
                    out.push_str(&format!("<{name}>{}</{name}>", xml_escape(value)));
                }
            }
            out.push_str("</conditions>");
            for block in blocks {
                render_block(block, out);
            }
            out.push_str("</overwrite>");
        }
    }
}

fn render_leaf(name: &str, value: &str, exclude: bool, out: &mut String) {
    if exclude {
        out.push_str(&format!("<{name} exclude=\"true\">"));
    } else {
        out.push_str(&format!("<{name}>"));
    }
    out.push_str(&xml_escape(value));
    out.push_str(&format!("</{name}>"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_renders_the_plausible_shapes() {
        let doc = BuildConstraints::parse(
            "<?xml version=\"1.0\"?><constraints><!-- c --><hardware>\
             <cpu><flag>sse2</flag><flag exclude=\"true\">EL0</flag></cpu>\
             <processors>4</processors><jobs>8</jobs>\
             <disk><size unit=\"G\">25</size></disk>\
             <memory><size unit=\"M\">1400</size></memory>\
             <physicalmemory><size unit=\"G\">2</size></physicalmemory></hardware>\
             <sandbox>kvm</sandbox><hostlabel exclude=\"true\">SLOW_CPU</hostlabel>\
             <linux><version><min>3.0</min><max>4.0</max></version><flavor>default</flavor></linux>\
             <overwrite><conditions><arch>x86_64</arch><package>kernel-debug</package></conditions>\
             <hardware><disk><size unit=\"G\">35</size></disk></hardware></overwrite></constraints>",
        )
        .unwrap();
        let rendered = doc.to_xml().unwrap();
        assert_eq!(BuildConstraints::parse(&rendered).unwrap(), doc);
        assert!(rendered.contains("<size unit=\"G\">25</size>"));
    }

    #[test]
    fn constructed_invalid_documents_never_render() {
        for doc in [
            BuildConstraints {
                exclude: None,
                blocks: Vec::new(),
            },
            BuildConstraints {
                exclude: None,
                blocks: vec![ConstraintBlock::Hardware(HardwareConstraints {
                    processors: Some(0),
                    ..HardwareConstraints::default()
                })],
            },
            BuildConstraints {
                exclude: None,
                blocks: vec![ConstraintBlock::HostLabel {
                    label: "a b".to_string(),
                    exclude: false,
                }],
            },
            BuildConstraints {
                exclude: None,
                blocks: vec![ConstraintBlock::HostLabel {
                    label: "a&b\u{1}\u{fffe}\u{ffff}".to_string(),
                    exclude: false,
                }],
            },
            BuildConstraints {
                exclude: None,
                blocks: vec![ConstraintBlock::Overwrite {
                    conditions: ConstraintConditions::default(),
                    blocks: vec![ConstraintBlock::Overwrite {
                        conditions: ConstraintConditions {
                            arch: vec!["x86_64".to_string()],
                            ..ConstraintConditions::default()
                        },
                        blocks: vec![ConstraintBlock::Sandbox {
                            sandbox: "kvm".to_string(),
                            exclude: false,
                        }],
                    }],
                }],
            },
        ] {
            assert!(doc.validate().is_err(), "{doc:?}");
            assert!(doc.to_xml().is_err(), "{doc:?}");
        }
    }

    #[test]
    fn refuses_exotic_and_malformed_shapes() {
        for body in [
            "",
            "<constraints/>",
            "<constraints><bogus>x</bogus></constraints>",
            "<constraints><hardware><disk><size unit=\"XB\">1</size></disk></hardware></constraints>",
            "<constraints><hardware><disk><size>1</size></disk></hardware></constraints>",
            "<constraints><hardware><processors>0</processors></hardware></constraints>",
            "<constraints><hardware><processors>2</processors><processors>4</processors></hardware></constraints>",
            "<constraints><hostlabel>a b</hostlabel></constraints>",
            "<constraints><overwrite><hardware><jobs>2</jobs></hardware></overwrite></constraints>",
            "<constraints><overwrite><conditions><arch>x</arch></conditions><overwrite/></overwrite></constraints>",
            "<constraints><linux><version><min>3.x</min></version></linux></constraints>",
            "<other><hardware><jobs>2</jobs></hardware></other>",
            "<constraints><hardware><jobs>2</jobs></hardware>",
            "<constraints a=\"1\"><hardware><jobs>2</jobs></hardware></constraints>",
            "<constraints><hardware><disk><size unit=\"G\">25<bogus/></size></disk></hardware></constraints>",
            "<constraints><hardware><?xml version=\"1.0\"?></hardware></constraints>",
            "<constraints><hardware><jobs>2</jobs></hardware></constraints><?xml version=\"1.0\"?>",
            "<constraints><hardware><cpu><flag>a</flag></cpu><cpu><flag>b</flag></cpu></hardware></constraints>",
            "<constraints><hardware><jobs>2</jobs></hardware><hardware><jobs>4</jobs></hardware></constraints>",
            "<constraints><linux><version><min>3.0</min></version><version><max>4.0</max></version></linux></constraints>",
            "<constraints><linux><flavor>a</flavor></linux><linux><flavor>b</flavor></linux></constraints>",
            "<constraints><hardware><cpu><flag>sse2</flag><flag exclude=\"true\">sse2</flag></cpu></hardware></constraints>",
            "<constraints><linux><version><min>4.0</min><max>3.0</max></version></linux></constraints>",
            "<!--c--><?xml version=\"1.0\"?><constraints><sandbox>kvm</sandbox></constraints>",
            " <?xml version=\"1.0\"?><constraints><sandbox>kvm</sandbox></constraints>",
            "<constraints><hostlabel>x</hostlabel><hostlabel exclude=\"true\">x</hostlabel></constraints>",
            "<constraints><sandbox>kvm</sandbox><sandbox exclude=\"true\">kvm</sandbox></constraints>",
        ] {
            assert!(BuildConstraints::parse(body).is_err(), "{body}");
        }
    }
}
