#!/usr/bin/env python3
"""Flag storytelling comments in a diff.

Only added lines are scanned, and only the comment portion of each line:
code, string literals, and Markdown prose are not checked. A comment states
current fact or why, in short form; process history and pending-state
narration belong in the pull request body.

Usage:
    scripts/check-narration-comments.py [--base REF]
    scripts/check-narration-comments.py --all
    scripts/check-narration-comments.py --self-test

Without --base, the scan covers origin/main...HEAD plus uncommitted
changes. With --all, every tracked file in the tree is scanned. Exit status is 1 when a finding is reported, 0 when clean,
2 on a usage or git error.
"""

import argparse
import os
import re
import stat
import subprocess
import sys

# Each entry is (label, pattern). Patterns match comment text only.
PATTERNS = [
    ("red-on-purpose", r"\bred[\s-]+on[\s-]+purpose\b"),
    ("red-on-purpose", r"\b(?:intentionally|deliberately)[\s-]+(?:red|failing)\b"),
    ("red-on-purpose", r"\bexpected[\s-]+to[\s-]+(?:fail|be[\s-]+red)\b"),
    (
        "pending-state",
        r"\b(?:keep|stays?|remain|red|failing|drop|remove|pin|zero|reject\w*|"
        r"not yet|temporary|interim|workaround|stopgap)\b(?:(?!\.\s|;)[^\n]){0,40}?"
        r"\b(?:until|(?<!at )once)\b(?:(?!\.\s|;)[^\n]){0,60}?"
        r"\b(?:published|released|merged|lands|landed)\b",
    ),
    (
        "pending-state",
        r"\b(?:until|once|when|after)\s+(?:that|auth|upstream)\b(?:(?!\.\s|;)[^\n]){0,40}?"
        r"\b(?:lands|landed)\b",
    ),
    (
        "pending-state",
        r"\b(?:until|once|when|after)\b(?:(?!\.\s|;)[^\n]){0,60}?"
        r"\b(?:published|released|merged|lands|landed)\b(?:(?!\.\s|;)[^\n]){0,40}?"
        r"\b(?:(?:remove|drop|revert|delete)\s+(?:this|it)|keep\s+the\s+pin)\b",
    ),
    (
        "pending-state",
        r"\b(?:remove|drop|revert|delete) this\b(?:(?!\.\s|;)[^\n]){0,40}?\b(?:once|when|after)\b",
    ),
    (
        "pending-state",
        r"(?:^|[.;:]\s*)(?:remove|drop|revert|delete)(?:\s+this)?\s+(?:once|after)\b",
    ),
    (
        "pending-state",
        r"(?:^|[.;:]\s*)(?:remove|drop|revert|delete)(?:\s+this)?\s+when\s+"
        r"(?:fixed|merged|published|released|upstream)\b",
    ),
    ("pending-state", r"\bfor[\s-]+now\b"),
    ("pending-state", r"\bfor\s+the\s+time\s+being\b"),
    ("pending-state", r"\bin\s+the\s+meantime\b"),
    # HTTP 1xx heads are a protocol term, not narration.
    ("interim", r"\binterim\b(?!\s+`?1xx\b)(?!\s+heads?\b)"),
    ("interim", r"\bwork-?around\b"),
    ("interim", r"\bstopgap\b"),
    ("interim", r"\bband-?aid\b"),
    ("interim", r"\b(?:just|simply|keep|keeps|keeping)\s+paper(?:s|ing)?\s+over\b"),
    (
        "interim",
        # Program Temporary Fix is a product term, not narration.
        r"(?<!program )\btemporary\s+(?:fix|hack|patch|solution|workaround|measure|shim|code|pin|exception|override|entry|allowlist|branch|check|flag|gate|rule)\b",
    ),
    ("interim", r"\b(?:is|are|was|were)\s+temporary\b"),
    ("interim", r"\btemporary\s+until\b"),
    (
        "interim",
        r"\btemporarily\s+(?:disable\w*|skip\w*|allow\w*|use|using|keep\w*|pin\w*|bypass\w*|ignore\w*)\b",
    ),
    ("interim", r"\btemp\s+(?:fix|hack|patch)\b"),
    ("interim", r"\bquick\s+hack\b"),
    ("interim", r"\bshort[-\s]term\s+(?:fix|hack|patch|solution)\b"),
    (
        "process-story",
        r"(?:^|[/!]\s*|[.;:]\s*|\(\s*)previously\b"
        r"|\bpreviously\s+(?:this|it|we|the)\b",
    ),
    ("process-story", r"(?<!\bis )(?<!\bare )(?<!\bbe )(?<!\bbeen )\bused to\b"),
    ("process-story", r"\bin\s+the\s+past\b"),
    ("process-story", r"\b(?:historically|formerly)\b"),
    ("process-story", r"\bat\s+the\s+time(?:\s+of\s+writing)?[.,;]|\bat\s+the\s+time\s+this\b"),
    ("process-story", r"\boriginally\s+(?:we|this|it)\b"),
    (
        "process-story",
        r"\bwe\s+(?:decided|chose|tried|found|noticed|learned|saw)\b",
    ),
    (
        "process-story",
        r"\bproven\s+(?:by|on|in)\s+(?:the\s+)?"
        r"(?:staging|live|production|ci|test|run|SUSE|Factory|Tumbleweed)\b",
    ),
    ("process-story", r"\bas\s+(?:discussed|agreed)\b"),
    ("process-story", r"\bper\s+(?:the\s+)?discussion\b"),
    ("process-story", r"\baddressing\s+(?:review|feedback)\b"),
    (
        "process-story",
        r"\bper\s+(?:the\s+)?review\s+(?:comment|feedback|request)s?\b",
    ),
    ("process-story", r"\bfollow-?up\s+to\b"),
    ("process-story", r"\bintroduced\s+in\s+(?:pr|#)"),
    ("process-story", r"\bsee\s+(?:pr|pull\s+request)\s+#\d+"),
]

COMPILED = [(label, re.compile(pat, re.IGNORECASE)) for label, pat in PATTERNS]

HASH_FILES = {
    ".py",
    ".sh",
    ".bash",
    ".zsh",
    ".fish",
    ".toml",
    ".yml",
    ".yaml",
    ".rb",
    ".pl",
    ".mk",
    ".awk",
    ".spec",
    ".service",
    ".timer",
}
# In these, # starts a comment anywhere outside a string (x=1# note).
HASH_ANY_FILES = {".py", ".toml", ".rb"}
# In these, triple-quoted strings span lines.
HASH_TRIPLE_FILES = {".py", ".toml"}
HASH_NAMES = {
    "dockerfile",
    "makefile",
    "justfile",
    ".gitignore",
    ".gitattributes",
    ".dockerignore",
    "cmakelists.txt",
}
SLASH_FILES = {
    ".rs",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".cc",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".mts",
    ".cts",
    ".css",
    ".scss",
    ".proto",
    ".go",
    ".java",
    ".kt",
    ".swift",
    ".zig",
    ".scala",
    ".cs",
    ".dart",
    ".groovy",
    ".gradle",
    ".tf",
    ".hcl",
    ".php",
}
SKIP_SUFFIXES = {".md", ".markdown", ".txt", ".lock", ".snap"}


def comment_kind(path):
    """Return a comment kind for a diff path, or None to skip it.

    Hash kinds carry flags: 'hash-any' (# starts a comment anywhere
    outside a string) and 'hash-any-triple' (triple-quoted strings).
    """
    name = path.rsplit("/", 1)[-1]
    lower = name.lower()
    dot = name.rfind(".")
    suffix = name[dot:].lower() if dot > 0 else ""
    if lower in HASH_NAMES:
        return "hash"
    if suffix in SKIP_SUFFIXES:
        return None
    if suffix in HASH_FILES or lower.startswith(("dockerfile.", "makefile.")):
        kind = "hash"
        if suffix in HASH_ANY_FILES:
            kind += "-any"
        if suffix in HASH_TRIPLE_FILES:
            kind += "-triple"
        return kind
    if suffix in SLASH_FILES:
        return "slash"
    return None


CHAR_LITERAL = re.compile(r"'(?:\\.|[^'\\])'")
RAW_STRING = re.compile(r'[bc]?r(#*)"')


def _skip_quoted(line, i, quote, escapes):
    """Index just past the closing quote, or None if it spans lines."""
    j = i + 1
    while j < len(line):
        if escapes and line[j] == "\\":
            j += 2
            continue
        if line[j] == quote:
            return j + 1
        j += 1
    return None


def _slash_comment(line, state):
    """Collect slash-comment segments; state carries block/string spans."""
    if not state and not any(mark in line for mark in ("//", "/*", '"', "`", "'")):
        return [], state
    segments = []
    i = 0
    while i < len(line):
        if state.get("raw") is not None:
            end = line.find('"' + "#" * state["raw"], i)
            if end < 0:
                return segments, state
            i = end + 1 + state["raw"]
            state["raw"] = None
            continue
        if state.get("quote") is not None:
            end = _skip_quoted(line, i - 1, state["quote"], state["quote"] == '"')
            if end is None:
                return segments, state
            i = end
            state["quote"] = None
            continue
        if state.get("block", 0) > 0:
            start = i
            while i < len(line) and state["block"] > 0:
                if line.startswith("/*", i):
                    state["block"] += 1
                    i += 2
                elif line.startswith("*/", i):
                    state["block"] -= 1
                    if state["block"] == 0:
                        segments.append(line[start:i])
                        i += 2
                        start = None
                        break
                    i += 2
                else:
                    i += 1
            if state["block"] > 0:
                segments.append(line[start:])
                return segments, state
            continue
        if line.startswith("//", i):
            # /// and //! doc markers leave one residue character.
            segments.append(re.sub(r"^[/!] ?", "", line[i + 2 :]))
            return segments, state
        if line.startswith("/*", i):
            state["block"] = 1
            i += 2
            continue
        raw = RAW_STRING.match(line, i)
        if raw and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
            hashes = len(raw.group(1))
            end = line.find('"' + "#" * hashes, raw.end())
            if end < 0:
                state["raw"] = hashes
                return segments, state
            i = end + 1 + hashes
            continue
        ch = line[i]
        if ch == '"':
            end = _skip_quoted(line, i, '"', True)
            if end is None:
                state["quote"] = '"'
                return segments, state
            i = end
            continue
        if ch == "`":
            end = _skip_quoted(line, i, "`", False)
            if end is None:
                state["quote"] = "`"
                return segments, state
            i = end
            continue
        if ch == "'":
            char = CHAR_LITERAL.match(line, i)
            if char:
                i = char.end()
                continue
        i += 1
    return segments, state


def _hash_comment(line, kind, state):
    """Collect the hash-comment segment; state carries string spans."""
    if not state and "#" not in line and '"' not in line and "'" not in line:
        return [], state
    i = 0
    while i < len(line):
        if state.get("triple") is not None:
            end = line.find(state["triple"], i)
            if end < 0:
                return [], state
            i = end + 3
            state["triple"] = None
            continue
        if state.get("quote") is not None:
            quote = state["quote"]
            end = _skip_quoted(line, i - 1, quote, quote == '"' or "triple" in kind)
            if end is None:
                return [], state
            i = end
            state["quote"] = None
            continue
        if "triple" in kind and line[i : i + 3] in ('"""', "'''"):
            marker = line[i : i + 3]
            end = line.find(marker, i + 3)
            if end < 0:
                state["triple"] = marker
                return [], state
            i = end + 3
            continue
        ch = line[i]
        if ch == "#":
            # ${#name} is a length expansion; a comment marker starts
            # a word except in hash-any languages (x=1# note).
            if "any" in kind or i == 0 or line[i - 1] in " \t;|&()":
                if i == 0 and line.startswith("#!"):
                    return [], state
                return [line[i + 1 :]], state
            i += 1
            continue
        if ch == '"':
            end = _skip_quoted(line, i, '"', True)
            if end is None:
                state["quote"] = '"'
                return [], state
            i = end
            continue
        if ch == "'":
            # An apostrophe inside a word (don't) opens no string; a
            # quote after a prefix (f'...') or a separator does.
            prev = line[i - 1] if i else ""
            prefix = prev in "fFrRbB" and (
                i < 2 or not (line[i - 2].isalnum() or line[i - 2] == "_")
            )
            if i == 0 or prev in " \t=:(,[{;|&" or prefix:
                end = _skip_quoted(line, i, "'", "triple" in kind)
                if end is None:
                    state["quote"] = "'"
                    return [], state
                i = end
                continue
        i += 1
    return [], state


def comment_text(line, kind, state):
    """Extract comment text and the lexer state for the next line.

    Every comment segment on the line is returned, joined by a space.
    State spans block comments and multi-line strings within a hunk.
    """
    if kind == "slash":
        segments, state = _slash_comment(line, state)
    else:
        segments, state = _hash_comment(line, kind, state)
    text = " ".join(segment.strip() for segment in segments if segment.strip())
    return text or None, state


def _diff_path(target):
    """Decode a +++ target: /dev/null, b/path, or a C-quoted path."""
    target = target.strip()
    if target == "/dev/null":
        return None
    if target.startswith('"') and target.endswith('"') and len(target) > 1:
        try:
            raw = target[1:-1].encode("utf-8").decode("unicode_escape")
            target = raw.encode("latin-1").decode("utf-8", errors="replace")
        except (UnicodeDecodeError, UnicodeEncodeError):
            target = target[1:-1]
    else:
        target = target.split("\t", 1)[0]
    return target[2:] if target.startswith("b/") else target


def _prefix(path, kind, contents, cache):
    """Lexer state and comment text before each line of a target file.

    Returns (states, texts) indexed by line number minus one, or
    (None, None) when the target file content is unavailable.
    """
    if path in cache:
        return cache[path]
    lines = contents.get(path) if contents else None
    if lines is None:
        cache[path] = (None, None)
        return cache[path]
    states = []
    texts = []
    state = {}
    for line in lines:
        states.append(dict(state))
        text, state = comment_text(line, kind, state)
        texts.append(text)
    cache[path] = (states, texts)
    return cache[path]


def _scan_added(path, kind, added, contents, cache):
    """Findings for added (line_no, line) pairs of one file.

    Lexical state comes from the target file when its content is
    available, so an edit inside an existing block comment or
    multi-line string is judged in context; only added lines are
    reported. Without content, state streams across the added
    lines of each contiguous run.
    """
    findings = []
    if not kind:
        return findings
    states, texts = _prefix(path, kind, contents, cache)
    pending = None  # (joined comment text, already reported)
    stream_state = {}
    previous_no = None
    for line_no, line in added:
        contiguous = previous_no is not None and line_no == previous_no + 1
        if not contiguous:
            pending = None
            stream_state = {}
            if texts is not None and 1 < line_no <= len(texts) + 1:
                # Seed a wrapped phrase from the comment lines
                # directly above, unless they already match alone.
                seed = []
                index = line_no - 2
                while index >= 0 and texts[index]:
                    seed.append(texts[index])
                    index -= 1
                if seed:
                    joined = " ".join(reversed(seed))[-240:]
                    if not any(pattern.search(joined) for _, pattern in COMPILED):
                        pending = (joined, False)
        if states is not None and 1 <= line_no <= len(states):
            text, _ = comment_text(line, kind, dict(states[line_no - 1]))
        else:
            text, stream_state = comment_text(line, kind, stream_state)
        previous_no = line_no
        if not text:
            pending = None
            continue
        reported = False
        for label, pattern in COMPILED:
            if pattern.search(text):
                findings.append((path, line_no, label, text))
                reported = True
                break
        if pending is None:
            pending = (text, reported)
        else:
            joined, was_reported = pending
            joined = f"{joined} {text}"[-240:]
            if not was_reported and not reported:
                # A phrase wrapped across comment lines is one
                # comment; scan the joined text.
                for label, pattern in COMPILED:
                    match = pattern.search(joined)
                    if match:
                        window = joined[max(0, match.start() - 40) : match.end() + 40]
                        findings.append((path, line_no, label, window))
                        reported = True
                        break
            pending = (joined, was_reported or reported)
    return findings


def scan_diff(diff, contents=None):
    """Return findings as (path, line_no, label, text) for a unified diff.

    `contents` maps a path to its target-file lines when available.
    """
    findings = []
    cache = {}
    path = None
    kind = None
    line_no = 0
    remaining_old = 0
    remaining_new = 0
    added = []

    def flush():
        nonlocal added
        if added and path is not None:
            findings.extend(_scan_added(path, kind, added, contents, cache))
        added = []

    for raw in diff.splitlines():
        if remaining_old > 0 or remaining_new > 0:
            # Inside a hunk every line is content, even one that
            # looks like a file header (`+++ name;`).
            if raw.startswith("+"):
                remaining_new -= 1
                added.append((line_no, raw[1:]))
                line_no += 1
            elif raw.startswith("-"):
                remaining_old -= 1
                flush()
            elif raw.startswith("\\"):
                continue
            else:
                remaining_old -= 1
                remaining_new -= 1
                line_no += 1
                flush()
            continue
        if raw.startswith("+++ "):
            flush()
            path = _diff_path(raw[4:])
            kind = comment_kind(path) if path else None
            continue
        if raw.startswith("@@"):
            flush()
            match = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", raw)
            if match:
                remaining_old = int(match.group(2) or 1)
                remaining_new = int(match.group(4) or 1)
                line_no = int(match.group(3))
            else:
                remaining_old = remaining_new = 0
            continue
    flush()
    return findings


def _read_lines(path):
    """Target-file lines for a regular UTF-8 file, or None."""
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
        with open(path, encoding="utf-8", errors="strict") as handle:
            return handle.read().splitlines()
    except (OSError, UnicodeDecodeError):
        return None


def _contents_for(diff):
    """Target-file lines for every path named by a diff."""
    contents = {}
    for raw in diff.splitlines():
        if raw.startswith("+++ "):
            path = _diff_path(raw[4:])
            if path and path not in contents:
                lines = _read_lines(path)
                if lines is not None:
                    contents[path] = lines
    return contents


def _ls_files(args):
    """Tracked or untracked paths, NUL-split so quoted names survive."""
    result = subprocess.run(
        ["git", "ls-files", "-z", *args],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(result.stderr.strip(), file=sys.stderr)
        raise SystemExit(2)
    return [path for path in result.stdout.split("\0") if path]



def git_diff(args):
    result = subprocess.run(
        ["git", "diff", "--unified=0", "--no-color", *args],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(result.stderr.strip(), file=sys.stderr)
        raise SystemExit(2)
    return result.stdout


def resolvable(ref):
    result = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
        capture_output=True,
        text=True,
    )
    return result.returncode == 0


def collect_diff(base):
    if base:
        if base.startswith("-"):
            print(f"invalid --base ref: {base}", file=sys.stderr)
            raise SystemExit(2)
        if set(base) == {"0"}:
            # A push with no prior commit diffs against the parent, if any.
            if not resolvable("HEAD^"):
                diff = git_diff(["4b825dc642cb6eb9a060e54bf8d69288fbee4904", "HEAD"])
                return diff, _contents_for(diff)
            base = "HEAD^"
        elif not resolvable(base):
            # Fail closed: scanning a narrower diff than asked for
            # would report clean on commits never checked.
            print(f"--base ref does not resolve: {base}", file=sys.stderr)
            raise SystemExit(2)
        diff = git_diff([f"{base}...HEAD"])
        return diff, _contents_for(diff)
    parts = []
    if resolvable("origin/main"):
        parts.append(git_diff(["origin/main...HEAD"]))
    else:
        print("origin/main does not resolve; committed diff not scanned", file=sys.stderr)
    parts.append(git_diff(["HEAD"]))
    untracked, contents = untracked_diff()
    parts.append(untracked)
    diff = "\n".join(parts)
    contents.update(_contents_for(diff))
    return diff, contents


def untracked_diff():
    """Synthesize an added-file diff for each untracked file."""
    parts = []
    contents = {}
    for path in _ls_files(["--others", "--exclude-standard"]):
        lines = _read_lines(path)
        if lines is None:
            continue
        contents[path] = lines
        parts.append(sample_diff(path, lines))
    return "\n".join(parts), contents


def collect_all():
    """Synthesize an added-file diff for every tracked file."""
    parts = []
    contents = {}
    for path in _ls_files([]):
        if comment_kind(path) is None:
            continue
        lines = _read_lines(path)
        if lines is None:
            continue
        contents[path] = lines
        parts.append(sample_diff(path, lines))
    return "\n".join(parts), contents


def sample_diff(path, lines):
    body = "\n".join("+" + line for line in lines)
    return (
        f"diff --git a/{path} b/{path}\n"
        f"--- a/{path}\n+++ b/{path}\n"
        f"@@ -0,0 +1,{len(lines)} @@\n{body}\n"
    )


def self_test():
    flagged = [
        ("src/lib.rs", ["// Red on purpose until the crate is published."]),
        ("src/lib.rs", ["// Keep this failing until geectl 0.5.0 is released."]),
        ("src/lib.rs", ["let x = 1; // interim shim for now"]),
        ("src/lib.rs", ["// Temporary fix; remove this once upstream merges."]),
        ("src/lib.rs", ["/// Workaround for the missing leaf."]),
        ("src/lib.rs", ["// Previously this used to retry three times."]),
        ("src/lib.rs", ["// We decided to cache the token here."]),
        ("src/lib.rs", ["/* Proven by the staging run. */"]),
        ("src/lib.rs", ["/* Cache shape.", " * In the meantime the old path stays.", " */"]),
        ("scripts/tool.sh", ["# Stopgap until the fix is merged."]),
        ("config.toml", ["key = 1 # for the time being"]),
        ("src/lib.rs", ["/* Cache shape.", "Interim until the API lands.", "*/"]),
        ("src/lib.rs", ["// red-on-purpose, expected-to-fail"]),
        ("src/lib.rs", ["/* Cache shape. */ // interim shim"]),
        ("src/lib.rs", ["/* /* nested */ interim for now */"]),
        ("src/lib.rs", ["let quote = '\"'; // interim shim"]),
        ("src/lib.rs", ["// until the crate is", "// published, keep the pin"]),
        ("src/lib.rs", ["/* Cache shape.", "  interim until the API lands", "  */"]),
        ("src/tool.py", ["x = 1# interim shim"]),
        ("config.yml", ["name: don't # interim shim"]),
        ("completions/geectl.fish", ["# interim shim"]),
        ("packaging/geectl.spec", ["# interim shim"]),
        ("units/geectl.service", ["# interim shim"]),
        ("src/lib.rs", ["// Remove after release; delete when fixed."]),
        ("src/lib.rs", ["// Historically this retried three times."]),
        ("src/lib.rs", ["// It stays red until the Dependabot PR is merged."]),
    ]
    flagged_diffs = [
        # An added line that looks like a file header is content.
        "diff --git a/src/x.c b/src/x.c\n--- a/src/x.c\n+++ b/src/x.c\n"
        "@@ -1,0 +2 @@\n+++ interim; // for now\n",
        # A C-quoted path still names the file.
        'diff --git "a/my dir/x.rs" "b/my dir/x.rs"\n'
        '--- "a/my dir/x.rs"\n+++ "b/my dir/x.rs"\n'
        "@@ -0,0 +1 @@\n+// interim shim\n",
    ]
    clean = [
        ("src/lib.rs", ["// Retry until the server responds."]),
        ("src/lib.rs", ["// The temporary directory is removed on drop."]),
        ("src/lib.rs", ["let msg = \"red on purpose for now\";"]),
        ("src/lib.rs", ["let url = \"https://example.invalid/for-now\";"]),
        ("src/lib.rs", ["let temporary_dir = make_dir(); // Removed on drop."]),
        ("docs/guide.md", ["This stays red on purpose for now."]),
        ("src/lib.rs", ["// Cache the token: the API rejects reuse."]),
        ("scripts/tool.sh", ["echo 'interim workaround' # Print the label."]),
        ("src/lib.rs", ["// The key is used to sign tokens."]),
        ("src/lib.rs", ["// A temporary credential expires in an hour."]),
        ("scripts/tool.sh", ["count=${#items[@]} # Print the count."]),
        ("src/lib.rs", ["/// Program Temporary Fix operations."]),
        ("src/lib.rs", ["/// Interim 1xx heads are skipped."]),
        ("src/lib.rs", ["// One line per review, the labels last."]),
        ("src/lib.rs", ["// A previously built root keeps the shape."]),
        ("src/lib.rs", ["// Delete the entry when it expires."]),
        ("src/lib.rs", ['let s = r##"a "# // interim"##;']),
        ("src/lib.rs", ['let s = r#"line', "// interim in a raw string", '"#;']),
        ("src/app.ts", ["let s = `// interim`;"]),
        ("src/tool.py", ['x = "a\\" # interim"']),
        ("src/tool.py", ['x = """', " # interim in a docstring", '"""']),
        ("src/lib.rs", ["let y = a", "    * interim;"]),
        ("src/lib.rs", ["    *interim = 1;"]),
        ("src/lib.rs", ["// After the commit lands, the package sync runs."]),
        ("src/lib.rs", ["// Clean roots when that request is merged."]),
        ("src/lib.rs", ["// Directories temporarily opened for the test."]),
        ("src/lib.rs", ["// Correctness is proven by induction."]),
    ]
    clean_diffs = [
        # Block state does not leak into the next hunk.
        (
            "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n"
            "+++ b/src/lib.rs\n@@ -1,0 +2 @@\n+/* Cache shape.\n"
            "@@ -50,0 +51 @@\n+let interim = 1;\n",
            None,
        ),
        # An edit inside an existing raw string is string content,
        # judged from the target file, not the zero-context diff.
        (
            "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n"
            "+++ b/src/lib.rs\n@@ -2 +2 @@\n-// old\n+// for now\n",
            {"src/lib.rs": ['let s = r#"line', "// for now", '"#;']},
        ),
        # A dereference assignment is code, not a block continuation.
        (
            "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n"
            "+++ b/src/lib.rs\n@@ -1,0 +2 @@\n+* message = \"for now\";\n",
            {"src/lib.rs": ["let message = &mut String::new();", '* message = "for now";']},
        ),
    ]
    flagged_diffs_with_contents = [
        # An edit inside an existing block comment is a comment.
        (
            "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n"
            "+++ b/src/lib.rs\n@@ -2 +2 @@\n-  old\n+  interim shim\n",
            {"src/lib.rs": ["/* Cache shape.", "  interim shim", "*/"]},
        ),
    ]
    failures = []
    for path, lines in flagged:
        if not scan_diff(sample_diff(path, lines), {path: lines}):
            failures.append(f"not flagged: {path}: {lines[0]}")
    for path, lines in clean:
        found = scan_diff(sample_diff(path, lines), {path: lines})
        if found:
            failures.append(f"false positive: {path}: {lines[0]} -> {found}")
    for diff in flagged_diffs:
        if not scan_diff(diff):
            failures.append(f"not flagged: diff sample {diff!r}")
    for diff, contents in flagged_diffs_with_contents:
        if not scan_diff(diff, contents):
            failures.append(f"not flagged: diff sample {diff!r}")
    for diff, contents in clean_diffs:
        found = scan_diff(diff, contents)
        if found:
            failures.append(f"false positive: diff sample -> {found}")
    if failures:
        for failure in failures:
            print(f"self-test: {failure}", file=sys.stderr)
        return 1
    flagged_count = len(flagged) + len(flagged_diffs) + len(flagged_diffs_with_contents)
    clean_count = len(clean) + len(clean_diffs)
    print(f"self-test: {flagged_count} flagged, {clean_count} clean, all as expected")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", help="diff base ref; scans BASE...HEAD")
    parser.add_argument("--all", action="store_true", help="scan every tracked file")
    parser.add_argument("--self-test", action="store_true", help="run sample checks")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if args.all and args.base:
        parser.error("--all and --base are mutually exclusive")
    diff, contents = collect_all() if args.all else collect_diff(args.base)
    findings = scan_diff(diff, contents)
    seen = set()
    unique = []
    for finding in findings:
        if finding not in seen:
            seen.add(finding)
            unique.append(finding)
    for path, line_no, label, text in unique:
        print(f"{path}:{line_no}: narration comment ({label}): {text}")
    if unique:
        print(
            "Comments state current fact or why, short. "
            "Move process and pending-state narration to the pull request body.",
            file=sys.stderr,
        )
        return 1
    print("narration comments: clean")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
