#!/usr/bin/env python3
"""Flag storytelling comments in a diff.

The pattern set is bounded and heuristic: it flags the listed
phrasing shapes, not every English paraphrase of them. A clean
scan means no listed shape matched; review still owns the rest.

Only added lines are scanned, and only the comment portion of each line:
code, string literals, and Markdown prose are not checked. A comment states
current fact or why, in short form; process history and pending-state
narration belong in the pull request body.

Usage:
    scripts/check-narration-comments.py [--base REF]
    scripts/check-narration-comments.py --all
    scripts/check-narration-comments.py --self-test

Without --base, the scan covers origin/main...HEAD plus uncommitted
changes; an unresolvable origin/main fails closed, like an
unresolvable --base. With --all, every tracked file with a known
comment syntax is scanned, including extensionless scripts whose
shebang names a known interpreter and shell startup files. Lexical
state for a committed diff comes from the HEAD blob, so a dirty
worktree neither hides committed narration nor invents it; state
for uncommitted and untracked files comes from the worktree.
Markdown and plain-text prose, lockfiles, snapshot files, compressed
man pages, and the verbatim Tumbleweed fixture named in
VERBATIM_PATHS are not scanned. A tracked or untracked path that
cannot be read as a regular file (a symlink, an unreadable file) is
reported on stderr and skipped. Exit status is 1 when a finding is
reported, 0 when clean, 2 on a usage or git error.
"""

import argparse
import os
import re
import stat
import subprocess
import sys

# Each entry is (label, pattern). Patterns match comment text only.
# The set is bounded: listed shapes flag, paraphrases outside the
# list are review's job, and domain shapes in the self-test clean
# set stay clean.
_PENDING_VERB = (
    r"(?:published|publishes|released|releases|merged|merges|"
    r"lands|landed|ships|shipped|is\s+fixed)"
)
_PENDING_SUBJECT = (
    r"(?:upstream|the\s+(?:fix|release|crate|api|pr|next\s+\w+)|"
    r"release|\d+\.\d+)"
)
_DOMAIN_NOUN = (
    r"(?:entry|file|lock|cache|record|row|item|name|value|key|"
    r"token|directory|dir)"
)
_CODE_NOUN = (
    r"(?:pin|shim|branch|check|fallback|work[\s-]?around|hack|"
    r"code|path|allowlist|exception|override|gate|rule)"
)
_CODE_SUBJECT = (
    r"(?:this(?!\s+" + _DOMAIN_NOUN + r"\b)|both(?:\s+paths?)?|"
    r"the\s+" + _CODE_NOUN + r")"
)
_CODE_NOUN_SUBJECT = (
    r"(?:both(?:\s+paths?)?|(?:the|this)\s+" + _CODE_NOUN + r")"
)
_LIST_MARK = r"(?:[-*>!+][ \t]*){0,2}(?:\[[xX ]\][ \t]*)?"
PATTERNS = [
    ("red-on-purpose", r"\b(?:red|failing|broken)[\s-]+on[\s-]+purpose\b"),
    (
        "red-on-purpose",
        r"\b(?:intentionally|deliberately)[\s-]+(?:red|failing|broken)\b",
    ),
    ("red-on-purpose", r"\bexpected[\s-]+to[\s-]+(?:fail|be[\s-]+red)\b"),
    (
        "red-on-purpose",
        r"\bexpected[\s-]+failure\b(?:(?!\.\s|;)[^\n]){0,40}?"
        r"\b(?:until|once)\b",
    ),
    # A pending clause flags with a narration starter, a code
    # subject, or a release subject. A runtime subject with a
    # merged/released/published state stays clean.
    (
        "pending-state",
        r"\b(?:red|failing|not yet)\b(?:(?!\.\s|;)[^\n]){0,40}?"
        r"\b(?:until|(?<!at )once)\b(?:(?!\.\s|;)[^\n]){0,60}?"
        + _PENDING_VERB
        + r"\b",
    ),
    (
        "pending-state",
        r"\b(?:keep|stays?|remains?|drop|remove|pin|zero|reject\w*)\b"
        r"(?:(?!\.\s|;)[^\n]){0,40}?\b"
        + _CODE_SUBJECT
        + r"\b(?:(?!\.\s|;)[^\n]){0,40}?"
        r"\b(?:until|(?<!at )once)\b(?:(?!\.\s|;)[^\n]){0,60}?"
        + _PENDING_VERB
        + r"\b",
    ),
    (
        "pending-state",
        r"\b(?:keep|stays?|remains?|drop|remove|pin|zero|reject\w*|"
        r"temporary|interim|work[\s-]?around|stop[\s-]?gap)\b"
        r"(?:(?!\.\s|;)[^\n]){0,40}?"
        r"\b(?:until|(?<!at )once)\b(?:(?!\.\s|;)[^\n]){0,40}?"
        + _PENDING_SUBJECT
        + r"\b(?:(?!\.\s|;)[^\n]){0,40}?"
        + _PENDING_VERB
        + r"\b",
    ),
    (
        "pending-state",
        r"\b(?:until|once|when|after)\s+(?:that|auth|upstream)\s+"
        r"(?:lands|landed|merges|ships|publishes|releases|is\s+fixed)\b",
    ),
    (
        "pending-state",
        r"\b(?:until|once|when|after)\b(?:(?!\.\s|;)[^\n]){0,60}?"
        + _PENDING_VERB
        + r"\b(?:(?!\.\s|;)[^\n]){0,40}?"
        r"\b(?:(?:remove|drop|revert|delete)\s+"
        + _CODE_NOUN_SUBJECT
        + r"|keep\s+the\s+pin)\b",
    ),
    (
        "pending-state",
        r"\b(?:until|once|when|after)\b(?:(?!\.\s|;)[^\n]){0,40}?"
        + _PENDING_SUBJECT
        + r"\b(?:(?!\.\s|;)[^\n]){0,40}?"
        + _PENDING_VERB
        + r"\b(?:(?!\.\s|;)[^\n]){0,40}?"
        r"\b(?:remove|drop|revert|delete)\s+(?:this|it)\b",
    ),
    (
        "pending-state",
        r"\b(?:once|when|after)\b(?:(?!\.\s|;)[^\n]){0,40}?"
        + _PENDING_SUBJECT
        + r"\b(?:(?!\.\s|;)[^\n]){0,40}?"
        r"\b(?:is\s+(?:out|available|fixed)|"
        + _PENDING_VERB
        + r")\b(?:(?!\.\s|;)[^\n]){0,40}?"
        r"\b(?:remove|drop|revert|delete)\s+"
        + _CODE_SUBJECT
        + r"\b",
    ),
    # Removal of a code subject flags; removal of a runtime
    # record (entry, file, lock) at a state change stays clean.
    (
        "pending-state",
        r"\b(?:remove|drop|revert|delete)\s+"
        + _CODE_NOUN_SUBJECT
        + r"\b(?:(?!\.\s|;)[^\n]){0,40}?\b(?:once|when|after)\b",
    ),
    (
        "pending-state",
        r"\b(?:remove|drop|revert|delete)\s+(?:this|it)\s+"
        r"(?:once|when|after)\b(?:(?!\.\s|;)[^\n]){0,40}?"
        r"(?:"
        + _PENDING_SUBJECT
        + r"|"
        + _PENDING_VERB
        + r"|fixed|is\s+(?:out|available))\b",
    ),
    (
        "pending-state",
        r"(?:^|[.;:]\s*)"
        + _LIST_MARK
        + r"(?:remove|drop|revert|delete)(?:\s+(?:"
        + _CODE_SUBJECT
        + r"|it)"
        + r")?\s+(?:once|after)\s+"
        + _PENDING_SUBJECT
        + r"\b",
    ),
    (
        "pending-state",
        r"(?:^|[.;:]\s*)"
        + _LIST_MARK
        + r"(?:remove|drop|revert|delete)(?:\s+(?:"
        + _CODE_SUBJECT
        + r"|it)"
        + r")?\s+(?:once|after)\s+"
        r"(?:fixed|merged|published|released|it\s+(?:lands|merges|ships))\b",
    ),
    (
        "pending-state",
        r"(?:^|[.;:]\s*)"
        + _LIST_MARK
        + r"(?:remove|drop|revert|delete)(?:\s+(?:"
        + _CODE_SUBJECT
        + r"|it)"
        + r")?\s+when\s+"
        r"(?:fixed|merged|published|released|upstream|"
        r"(?:\w+\s+){0,3}?is\s+available)\b",
    ),
    (
        "pending-state",
        r"\b(?:remove|drop|revert|delete)\s+in\s+the\s+next\s+"
        r"(?:release|version)\b",
    ),
    (
        "pending-state",
        r"\b(?:will\s+be|to\s+be|should\s+be|can\s+be)\s+"
        r"(?:removed|dropped|deleted|reverted)\s+(?:once|when|after)\s+"
        + _PENDING_SUBJECT
        + r"\b",
    ),
    (
        "pending-state",
        r"\bonly\s+needed\s+until\s+"
        + _PENDING_SUBJECT
        + r"\b",
    ),
    (
        "pending-state",
        r"\bpending\s+(?:the\s+)?(?:upstream|fix|release|merge)\b"
        r"|\bwaiting\s+(?:on|for)\s+upstream\b",
    ),
    ("pending-state", r"\bfor[\s-]+now\b"),
    ("pending-state", r"\bfor\s+the\s+time\s+being\b"),
    ("pending-state", r"\bin\s+the\s+meantime\b"),
    # Protocol and naming uses stay clean: 1xx heads, responses,
    # certificates, and hyphenated names such as interim-cache.
    (
        "interim",
        r"\binterim\b(?!\s+`?1xx\b)(?!\s+heads?\b)"
        r"(?!\s+responses?\b)(?!\s+certificates?\b)"
        r"(?![-\s]free\b)(?![-]\w)",
    ),
    (
        "interim",
        r"\bwork[\s-]?arounds?\b(?![-\s]free\b)(?!\s+flags?\b)(?![-]\w)",
    ),
    ("interim", r"\bstop[\s-]?gaps?\b(?![-\s]free\b)(?![-]\w)"),
    ("interim", r"\bband[\s-]?aids?\b(?![-\s]free\b)(?![-]\w)"),
    ("interim", r"\b(?:just|simply|keep|keeps|keeping)\s+paper(?:s|ing)?\s+over\b"),
    (
        "interim",
        # Program Temporary Fix is a product term, not narration.
        # A runtime branch or check file is a domain object.
        r"(?<!program )\btemporary\s+(?:fix(?:e?s)?|hacks?|patch(?:e?s)?|solutions?|work[\s-]?arounds?|measures?|shims?|code|pins?|exceptions?|overrides?|allowlists?|branch(?:e?s)?(?!\s+(?:names?|is|was|created)\b)|checks?(?!\s+(?:files?|dirs?|director(?:y|ies)|paths?|names?)\b)|flags?|gates?|rules?)\b",
    ),
    ("interim", r"\b(?:is|are|was|were)\s+temporary\b"),
    ("interim", r"\btemporary\s+until\b"),
    # A filesystem path is a domain noun; a route through code is not.
    ("interim", r"\btemporary\s+paths?\s+(?:through|via)\b"),
    (
        "interim",
        r"(?:^|[.;:]\s*)"
        + _LIST_MARK
        + r"temporary\s*(?:[.;]|$)",
    ),
    (
        "interim",
        r"\btemporarily\s+(?:disable\w*|skip\w*|allow\w*|use|using|keep\w*|pin\w*|bypass\w*|ignore\w*)\b",
    ),
    (
        "interim",
        r"\b(?:disabled|skipped|allowed|kept|pinned|bypassed|ignored|"
        r"removed|dropped)\s+temporarily\b",
    ),
    ("interim", r"\btemp\s+(?:fix(?:e?s)?|hacks?|patch(?:e?s)?)\b"),
    ("interim", r"\bquick\s+(?:hacks?|fix(?:e?s)?)\b"),
    ("interim", r"\bdirty\s+hacks?\b"),
    ("interim", r"\b(?:a\s+)?hacks?\s+for\b"),
    (
        "interim",
        r"\bshort[-\s]term\s+(?:fix(?:e?s)?|hacks?|patch(?:e?s)?|solutions?)\b",
    ),
    (
        "process-story",
        r"(?:^|[/!]\s*|[.;:]\s*|\(\s*)"
        + _LIST_MARK
        + r"previously\b"
        r"|\bpreviously\s+(?:this|it|we|the)\b",
    ),
    # A pronoun subject is past habit; a noun subject with a later
    # copula is the purpose form ("a key used to sign tokens is ...").
    (
        "process-story",
        r"(?:^|[.;:]\s*)"
        + _LIST_MARK
        + r"used to\b"
        r"|\b(?:this|it|we|they|he|she|you|i)\s+used to\b",
    ),
    (
        "process-story",
        r"(?<!\bis )(?<!\bare )(?<!\bbe )(?<!\bbeen )\bused to\b"
        r"(?!(?:\s+(?!be\b|have\b)\w+){1,7}?\s+(?:is|are|was|were)\b)",
    ),
    ("process-story", r"\bin\s+the\s+past\b"),
    (
        "process-story",
        r"\bhistorically\b(?!\s+significant\b)"
        r"|\bformerly\b(?![-\w])(?!\s+known\s+as\b)",
    ),
    ("process-story", r"\bat\s+the\s+time(?:\s+of\s+writing)?[.,;]|\bat\s+the\s+time\s+this\b"),
    ("process-story", r"\boriginally\s+(?:we|this|it|the|a|an)\b"),
    # Runtime observation stays clean: a found or seen object is
    # current state, a found or seen clause is process history.
    (
        "process-story",
        r"\bwe\s+(?:decided|chose|tried|noticed|learned|changed)\b"
        r"|\bwe\s+(?:found|saw)\s+that\b",
    ),
    (
        "process-story",
        r"\bproven\s+(?:by|on|in)\s+(?:the\s+)?"
        r"(?:staging|live|production|ci|test|run|SUSE|Factory|Tumbleweed)\b",
    ),
    (
        "process-story",
        r"\bas\s+(?:discussed|agreed)\b"
        r"|\bas\s+requested\s+in\s+(?:the\s+)?(?:review|feedback)\b",
    ),
    ("process-story", r"\bper\s+(?:the\s+)?discussion\b"),
    ("process-story", r"\baddressing\s+(?:review|feedback)\b"),
    (
        "process-story",
        r"\bper\s+(?:the\s+)?review\s+(?:comment|feedback|request)s?\b",
    ),
    ("process-story", r"\bfollow[\s-]?up\s+to\b"),
    (
        "process-story",
        r"\b(?:introduced|added|changed|removed|fixed)\s+in\s+(?:pr|#)",
    ),
    ("process-story", r"\bsee\s+(?:pr|pull\s+request)\s+#\d+"),
    (
        "process-story",
        r"\b(?:before|after)\s+this\s+(?:change|pr|commit)\b",
    ),
    (
        "process-story",
        r"\bin\s+an?\s+(?:earlier|previous|older)\s+"
        r"(?:version|release|build)\b",
    ),
    (
        "process-story",
        r"(?:^|[.;:]\s*)"
        + _LIST_MARK
        + r"the\s+old\s+(?:code|behaviour|behavior|"
        r"implementation|logic)\b",
    ),
    (
        "process-story",
        r"\bnew\s+(?:behaviour|behavior)\s*(?::|is\b)",
    ),
    (
        "process-story",
        r"(?:^|[.;:]\s*)"
        + _LIST_MARK
        + r"changed\s+to\b",
    ),
]

COMPILED = [(label, re.compile(pat, re.IGNORECASE)) for label, pat in PATTERNS]

HASH_LANG = {
    ".py": "py",
    ".sh": "sh",
    ".bash": "sh",
    ".zsh": "sh",
    ".ksh": "sh",
    ".fish": "fish",
    ".toml": "toml",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".rb": "rb",
    ".pl": "pl",
    ".mk": "mk",
    ".awk": "awk",
    ".spec": "spec",
    ".service": "systemd",
    ".timer": "systemd",
    ".conf": "conf",
    ".ini": "conf",
}
HASH_NAME_LANG = {
    "dockerfile": "dockerfile",
    "makefile": "mk",
    "justfile": "just",
    ".gitignore": "ignore",
    ".gitattributes": "ignore",
    ".dockerignore": "ignore",
    "cmakelists.txt": "cmake",
    ".editorconfig": "conf",
    # Shell startup files carry shell comments.
    ".bashrc": "sh",
    ".bash_profile": "sh",
    ".bash_login": "sh",
    ".bash_logout": "sh",
    ".bash_aliases": "sh",
    ".zshrc": "sh",
    ".zprofile": "sh",
    ".zlogin": "sh",
    ".zlogout": "sh",
    ".zshenv": "sh",
    ".profile": "sh",
    ".kshrc": "sh",
    ".shrc": "sh",
}
SLASH_LANG = {
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".cc": "cpp",
    ".js": "js",
    ".jsx": "jsx",
    ".mjs": "js",
    ".cjs": "js",
    ".ts": "ts",
    ".tsx": "tsx",
    ".mts": "ts",
    ".cts": "ts",
    ".css": "css",
    ".scss": "scss",
    ".proto": "proto",
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".swift": "swift",
    ".zig": "zig",
    ".scala": "scala",
    ".cs": "cs",
    ".dart": "dart",
    ".groovy": "groovy",
    ".gradle": "groovy",
    ".tf": "tf",
    ".hcl": "tf",
    ".php": "php",
}
SKIP_SUFFIXES = {".md", ".markdown", ".txt", ".lock", ".snap"}
XML_SUFFIXES = {".xml", ".plist", ".svg"}
XML_NAMES = {"_service"}
# Verbatim upstream text: the comments are upstream's, not this
# tree's, so the file is not scanned. Named by exact path; a second
# verbatim file is a second entry, never a pattern.
VERBATIM_PATHS = {"tests/local_build_e2e/tumbleweed.conf"}

JS_LANGS = {"js", "jsx", "ts", "tsx"}
JSX_LANGS = {"js", "jsx", "tsx"}
# Single quotes delimit strings in these slash languages. In the char
# languages below they delimit one character, and a Rust lifetime or a
# Scala symbol has no closing quote at all.
SINGLE_STRING_LANGS = JS_LANGS | {"css", "scss", "proto", "dart", "php", "groovy"}
CHAR_LANGS = {"rust", "c", "cpp", "go", "java", "kotlin", "scala", "cs", "zig"}
# Block comments nest in these languages.
NESTED_BLOCK_LANGS = {"rust", "kotlin", "scala", "swift", "dart"}
# A # comment sits beside the slash comments in these languages.
HASH_COMMENT_SLASH_LANGS = {"php", "tf"}
# In these hash languages # starts a comment anywhere outside a string
# (x=1# note). The rest require a token boundary or a line start.
HASH_ANY_LANGS = {"py", "toml", "rb", "pl", "awk", "cmake"}
HASH_LINE_LANGS = {"ignore", "systemd", "dockerfile"}
# Shell-shaped hash languages: quoted words concatenate, a backslash
# escapes the next character, and heredocs carry literal lines.
SHELL_HASH_LANGS = {"sh", "mk", "spec", "dockerfile", "just"}
OPERATOR_KEYWORDS = {
    "return",
    "typeof",
    "case",
    "delete",
    "void",
    "in",
    "instanceof",
    "new",
    "yield",
    "await",
    "else",
    "do",
    "throw",
    "import",
    "from",
    "of",
    "print",
    "puts",
    "say",
}


SHEBANG_LANG = {
    "sh": "hash:sh",
    "bash": "hash:sh",
    "zsh": "hash:sh",
    "ksh": "hash:sh",
    "dash": "hash:sh",
    "ash": "hash:sh",
    "mksh": "hash:sh",
    "fish": "hash:fish",
    "python": "hash:py",
    "perl": "hash:pl",
    "ruby": "hash:rb",
    "awk": "hash:awk",
    "gawk": "hash:awk",
    "mawk": "hash:awk",
    "node": "slash:js",
    "deno": "slash:ts",
    "bun": "slash:js",
    "php": "slash:php",
}


def _shebang_kind(first_line):
    """Comment kind from a shebang line, or None.

    The interpreter is the first word, or the first non-option,
    non-assignment word after env. A version suffix on the
    interpreter name (python3.11, perl5) is not part of the name.
    """
    if not first_line:
        return None
    line = first_line.lstrip("\ufeff")
    if not line.startswith("#!"):
        return None
    words = line[2:].split()
    if not words:
        return None
    interpreter = words[0].rsplit("/", 1)[-1]
    if interpreter == "env":
        interpreter = ""
        for word in words[1:]:
            if word.startswith("-") or re.fullmatch(r"[A-Za-z_]\w*=.*", word):
                continue
            interpreter = word.rsplit("/", 1)[-1]
            break
    interpreter = re.sub(r"[\d.]+$", "", interpreter).lower()
    return SHEBANG_LANG.get(interpreter)


def comment_kind(path, first_line=None):
    """Return a language-tagged comment kind, or None to skip the path.

    The tag carries the string syntax of the language, so a JS string,
    a Rust lifetime, and a Dart string each lex by their own rules.
    An extensionless path scans only when its first line is a shebang
    naming a known interpreter; prose such as LICENSE stays unscanned.
    """
    if path in VERBATIM_PATHS:
        return None
    name = path.rsplit("/", 1)[-1]
    lower = name.lower()
    dot = name.rfind(".")
    suffix = name[dot:].lower() if dot > 0 else ""
    if lower in HASH_NAME_LANG:
        return "hash:" + HASH_NAME_LANG[lower]
    if suffix in SKIP_SUFFIXES:
        return None
    if suffix in HASH_LANG:
        return "hash:" + HASH_LANG[suffix]
    if lower.startswith("dockerfile."):
        return "hash:dockerfile"
    if lower.startswith("makefile."):
        return "hash:mk"
    if suffix in SLASH_LANG:
        return "slash:" + SLASH_LANG[suffix]
    if suffix in XML_SUFFIXES or lower in XML_NAMES:
        return "xml:xml"
    # Roff man pages: a section digit with an optional letter suffix
    # (.1, .10, .3pm, .1p), or a roff source suffix. A compressed
    # page (.1.gz) is binary and stays unscanned.
    if re.fullmatch(r"\.\d+[a-z]*", suffix) or suffix in (".man", ".roff"):
        return "roff:roff"
    if not suffix:
        return _shebang_kind(first_line)
    return None


CHAR_LITERAL = re.compile(
    r"'(?:\\u\{[0-9A-Fa-f_]+\}|\\u[0-9A-Fa-f]{4}|\\U[0-9A-Fa-f]{8}"
    r"|\\x[0-9A-Fa-f]+|\\.|[^'\\])'"
)
RUST_RAW_STRING = re.compile(r'[bc]?r(#*)"')
CPP_RAW_STRING = re.compile(r'(?:u8|u|U|L)?R"([^()\s\\]{0,16})\(')
IDENTIFIER = re.compile(r"[^\W\d]\w*", re.UNICODE)
NUMBER = re.compile(r"[0-9][0-9A-Za-z_'.]*")
PAIRED_DELIMITERS = {"{": "}", "[": "]", "(": ")", "<": ">"}


def _copy_frame(frame):
    copied = dict(frame)
    if "shell_state" in copied:
        copied["shell_state"] = _copy_state(copied["shell_state"])
    return copied


def _copy_state(state):
    copied = dict(state)
    copied["stack"] = [_copy_frame(frame) for frame in state.get("stack", [])]
    copied["heredocs"] = [
        _copy_frame(item) for item in state.get("heredocs", [])
    ]
    return copied


def _string_frame(
    end,
    esc=True,
    multi=False,
    interps=(),
    open_="{",
    close="}",
    double_end=False,
    brace_escape=False,
    pair=None,
    regex=False,
    then=False,
    double_dollar=False,
):
    return {
        "t": "str",
        "end": end,
        "esc": esc,
        "multi": multi,
        "interps": tuple(interps),
        "open": open_,
        "close": close,
        "double_end": double_end,
        "brace_escape": brace_escape,
        "pair": pair,
        "pair_depth": 0,
        "regex": regex,
        "in_class": False,
        "then": then,
        "double_dollar": double_dollar,
    }


def _prefix_before(line, i, chars):
    """The run of `chars` ending at i, with a word boundary before it."""
    start = i
    while start > 0 and line[start - 1] in chars:
        start -= 1
    if start == i:
        return ""
    if start > 0 and (line[start - 1].isalnum() or line[start - 1] == "_"):
        return ""
    return line[start:i]


def _word_prefix_before(line, i, words):
    match = re.search(r"([A-Za-z]+)$", line[:i])
    if not match or match.group(1).lower() not in words:
        return ""
    start = match.start(1)
    if start > 0 and (line[start - 1].isalnum() or line[start - 1] == "_"):
        return ""
    return match.group(1).lower()


def _double_frame(lang, family, line, i, prev):
    """Frame and opener width for a double-quoted form at i, or None."""
    triple = line.startswith('"""', i)
    if family == "slash":
        if lang in JS_LANGS:
            if prev == "operand":
                return None
            return _string_frame('"'), 1
        if lang == "rust":
            return _string_frame('"', multi=True), 1
        if lang == "cs":
            prefix = _prefix_before(line, i, "$@")
            dollars = prefix.count("$")
            quotes = len(line[i:]) - len(line[i:].lstrip('"'))
            if quotes >= 3:
                interps = ("{" * dollars,) if dollars else ()
                frame = _string_frame(
                    '"' * quotes,
                    esc=False,
                    multi=True,
                    interps=interps,
                    open_="{" * dollars,
                    close="}" * dollars,
                )
                return frame, quotes
            if "@" in prefix:
                interps = ("{",) if dollars else ()
                frame = _string_frame(
                    '"',
                    esc=False,
                    multi=True,
                    interps=interps,
                    double_end=True,
                    brace_escape=bool(dollars),
                )
                return frame, 1
            interps = ("{",) if dollars else ()
            return _string_frame('"', interps=interps, brace_escape=bool(dollars)), 1
        if lang == "swift":
            hashes = _prefix_before(line, i, "#")
            count = len(hashes)
            if triple:
                if count:
                    frame = _string_frame(
                        '"""' + hashes,
                        multi=True,
                        interps=("\\" + hashes + "(",),
                        open_="(",
                        close=")",
                    )
                else:
                    frame = _string_frame(
                        '"""', multi=True, interps=("\\(",), open_="(", close=")"
                    )
                return frame, 3
            if count:
                frame = _string_frame(
                    '"' + hashes,
                    interps=("\\" + hashes + "(",),
                    open_="(",
                    close=")",
                )
                return frame, 1
            return _string_frame('"', interps=("\\(",), open_="(", close=")"), 1
        if lang in ("java", "kotlin", "scala", "dart", "groovy"):
            prefix = ""
            if lang == "scala":
                prefix = _word_prefix_before(line, i, {"s", "f", "raw"})
            if lang == "dart":
                prefix = _word_prefix_before(line, i, {"r"})
            raw = prefix in ("r", "raw")
            interps = ()
            if lang in ("kotlin", "dart", "groovy") and not raw:
                interps = ("${",)
            if lang == "scala" and prefix in ("s", "f"):
                interps = ("${",)
            if triple:
                esc = lang in ("java", "dart", "groovy") and not raw
                return _string_frame('"""', esc=esc, multi=True, interps=interps), 3
            esc = not raw or lang == "scala"
            return _string_frame('"', esc=esc, interps=interps), 1
        if lang == "php":
            return _string_frame('"', multi=True, interps=("{$", "${")), 1
        if lang == "tf":
            frame = _string_frame(
                '"', interps=("${", "%{"), double_dollar=True
            )
            return frame, 1
        if lang == "scss":
            return _string_frame('"', interps=("#{",)), 1
        return _string_frame('"'), 1
    # Hash family.
    if lang == "ignore":
        return None
    if lang == "yaml":
        prev_char = line[i - 1] if i else ""
        if i and prev_char not in " \t=:(,[{-?":
            return None
        if prev == "operand":
            words = line[:i].split()
            if not words or not words[-1].startswith(("&", "!")):
                return None
        return _string_frame('"', multi=True), 1
    if lang in ("systemd", "conf"):
        prev_char = line[i - 1] if i else ""
        if i and prev_char not in " \t=:":
            return None
        return _string_frame('"'), 1
    if lang == "py":
        prefixes = {"r", "b", "f", "u", "rb", "br", "rf", "fr"}
        prefix = _word_prefix_before(line, i, prefixes)
        interps = ("{",) if "f" in prefix.lower() else ()
        if triple:
            frame = _string_frame(
                '"""', multi=True, interps=interps, brace_escape=bool(interps)
            )
            return frame, 3
        return _string_frame('"', interps=interps, brace_escape=bool(interps)), 1
    if lang == "toml":
        if triple:
            return _string_frame('"""', multi=True), 3
        return _string_frame('"'), 1
    if lang == "just":
        # A recipe line is shell, so a substitution in its
        # quotes is code beside the {{ }} interpolation.
        shell = ("$(", "`") if line[:1] in (" ", "\t") else ()
        if triple:
            frame = _string_frame(
                '"""',
                multi=True,
                interps=("{{",) + shell,
                close="}}",
                open_="{{",
            )
            return frame, 3
        return (
            _string_frame(
                '"', interps=("{{",) + shell, close="}}", open_="{{"
            ),
            1,
        )
    if lang == "rb":
        return _string_frame('"', multi=True, interps=("#{",)), 1
    if lang == "pl":
        return _string_frame('"', multi=True), 1
    if lang == "awk":
        return _string_frame('"'), 1
    if lang == "cmake":
        return _string_frame('"', multi=True), 1
    if lang == "mk" and not line.startswith("\t"):
        # A # in a make variable value starts a comment even inside
        # quotes; only recipe lines lex as shell.
        return None
    # Shell-shaped and fish double quotes span lines. In shell
    # shapes a substitution inside the quotes is code, and a
    # heredoc opener there queues its literal lines.
    shell_line = lang in ("sh", "spec", "mk") or (
        lang == "dockerfile"
        and re.match(
            r"(?:RUN|CMD|ENTRYPOINT)\b", line.lstrip(), re.IGNORECASE
        )
    )
    interps = ("$(", "`") if shell_line else ()
    return _string_frame('"', multi=True, interps=interps), 1


def _single_frame(lang, family, line, i, prev):
    """Frame and opener width for a single-quoted form at i, or None."""
    triple = line.startswith("'''", i)
    if family == "slash":
        if lang in JS_LANGS:
            if prev == "operand":
                return None
            return _string_frame("'"), 1
        if lang == "dart":
            prefix = _word_prefix_before(line, i, {"r"})
            raw = prefix == "r"
            interps = () if raw else ("${",)
            if triple:
                return _string_frame("'''", esc=not raw, multi=True, interps=interps), 3
            return _string_frame("'", esc=not raw, interps=interps), 1
        if lang == "groovy":
            if triple:
                return _string_frame("'''", multi=True), 3
            return _string_frame("'"), 1
        if lang == "php":
            return _string_frame("'", multi=True), 1
        if lang == "scss":
            return _string_frame("'", interps=("#{",)), 1
        if lang in SINGLE_STRING_LANGS:
            return _string_frame("'"), 1
        return None
    if lang in ("ignore", "awk", "cmake"):
        return None
    if lang == "yaml":
        prev_char = line[i - 1] if i else ""
        if i and prev_char not in " \t=:(,[{-?":
            return None
        if prev == "operand":
            words = line[:i].split()
            if not words or not words[-1].startswith(("&", "!")):
                return None
        return _string_frame("'", esc=False, multi=True, double_end=True), 1
    if lang in ("systemd", "conf"):
        prev_char = line[i - 1] if i else ""
        if i and prev_char not in " \t=:":
            return None
        return _string_frame("'", esc=False), 1
    if lang == "py":
        prefixes = {"r", "b", "f", "u", "rb", "br", "rf", "fr"}
        prefix = _word_prefix_before(line, i, prefixes)
        interps = ("{",) if "f" in prefix.lower() else ()
        if triple:
            frame = _string_frame(
                "'''", multi=True, interps=interps, brace_escape=bool(interps)
            )
            return frame, 3
        return _string_frame("'", interps=interps, brace_escape=bool(interps)), 1
    if lang == "toml":
        if triple:
            return _string_frame("'''", esc=False, multi=True), 3
        return _string_frame("'", esc=False), 1
    if lang == "just":
        if triple:
            frame = _string_frame(
                "'''", esc=False, multi=True, interps=("{{",), close="}}", open_="{{"
            )
            return frame, 3
        return _string_frame("'", esc=False, interps=("{{",), close="}}", open_="{{"), 1
    if lang == "sh":
        # $'...' processes escapes; a plain '...' does not.
        esc = i > 0 and line[i - 1] == "$"
        return _string_frame("'", esc=esc, multi=True), 1
    if lang == "fish":
        return _string_frame("'", esc=True, multi=True), 1
    if lang in ("rb", "pl"):
        if lang == "pl" and i and (line[i - 1].isalnum() or line[i - 1] == "_"):
            # $Foo'bar is a package separator, not a string opener.
            if i + 1 < len(line) and (line[i + 1].isalpha() or line[i + 1] == "_"):
                return None
        return _string_frame("'", multi=True), 1
    if lang == "mk" and not line.startswith("\t"):
        return None
    # Shell-shaped single quotes span lines and take no escapes.
    return _string_frame("'", esc=False, multi=True), 1


def _backtick_frame(lang, family, line, i):
    if family == "slash":
        if lang in JS_LANGS:
            return _string_frame("`", multi=True, interps=("${",)), 1
        if lang == "go":
            return _string_frame("`", esc=False, multi=True), 1
        if lang == "php":
            return _string_frame("`", multi=True, interps=("{$", "${")), 1
        if lang in ("kotlin", "scala", "swift"):
            # A backquoted identifier.
            return _string_frame("`", esc=False), 1
        return None
    if lang == "just":
        if line.startswith("```", i):
            frame = _string_frame(
                "```", esc=False, multi=True, interps=("{{",), close="}}", open_="{{"
            )
            return frame, 3
        return _string_frame("`", esc=False, interps=("{{",), close="}}", open_="{{"), 1
    if lang == "rb":
        return _string_frame("`", multi=True, interps=("#{",)), 1
    if lang == "pl":
        return _string_frame("`", multi=True), 1
    return None


HEREDOC_PATTERNS = {
    "php": re.compile(r"<<<[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1"),
    "tf": re.compile(r"<<-?[ \t]*([A-Za-z_][A-Za-z0-9_]*)"),
    "rb": re.compile(r"<<([-~])?(['\"`]?)([A-Za-z_][A-Za-z0-9_]*)\2"),
    "pl": re.compile(
        r"<<(~)?(?:(['\"`])([A-Za-z_][A-Za-z0-9_]*)\2"
        r"|\\([A-Za-z_][A-Za-z0-9_]*)|([A-Za-z_][A-Za-z0-9_]*))"
    ),
}
SHELL_KEYWORDS = {
    "if",
    "then",
    "elif",
    "else",
    "while",
    "until",
    "do",
    "!",
    "time",
    "for",
    "case",
    "esac",
    "in",
    "select",
    "function",
}
SHELL_BUILTINS = {"declare", "typeset", "local", "readonly", "export"}
SHELL_ASSIGN_WORD = re.compile(r"[A-Za-z_]\w*(?:\[.*\])?\+?=.*", re.DOTALL)
SHELL_SUBSCRIPT_WORD = re.compile(r"[A-Za-z_]\w*\[")


def _shell_arith_ahead(line, j):
    """True when the (( at j opens an arithmetic command.

    A nested subshell pair closes with a separator at depth one
    before its second close; an arithmetic command reaches its
    )) first, with for-loop separators at depth two.
    """
    depth = 2
    k = j + 2
    while k < len(line):
        ch = line[k]
        if ch == "\\":
            k += 2
            continue
        if ch in "'\"":
            segment = _quoted_segment(line, k)
            if segment is None:
                return True
            k = segment[1]
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return True
        elif ch in ";&|" and depth < 2:
            return False
        k += 1
    return True


def _shell_segment_tokens(segment):
    """Words and redirection tokens in a shell command segment."""
    tokens = []
    j = 0
    target_next = False
    while j < len(segment):
        if segment[j] in " \t":
            j += 1
            continue
        operator = re.match(
            r"(?:\d*(?:>>|<<<|<<|<>|>&|<&|>\||>|<)|&>>|&>)", segment[j:]
        )
        if operator and not target_next:
            j += operator.end()
            # An attached target is part of the redirection; a
            # separated target is the next token.
            start = j
            while j < len(segment) and segment[j] not in " \t;|&<>()":
                if segment[j] in "'\"":
                    quoted = _quoted_segment(segment, j)
                    j = quoted[1] if quoted else len(segment)
                elif segment[j] == "\\":
                    j += 2
                else:
                    j += 1
            tokens.append(("redir", segment[start:j]))
            target_next = start == j
            continue
        if segment[j] in ";|&<>(){}":
            tokens.append(("op", segment[j]))
            j += 1
            target_next = False
            continue
        start = j
        parens = braces = 0
        while j < len(segment):
            ch = segment[j]
            if ch == "\\":
                j += 2
                continue
            if ch in "'\"":
                if ch == "'" and j > start and segment[j - 1] == "$":
                    j += 1
                    while j < len(segment) and segment[j] != "'":
                        j += 2 if segment[j] == "\\" else 1
                    j += 1
                else:
                    quoted = _quoted_segment(segment, j)
                    j = quoted[1] if quoted else len(segment)
                continue
            if ch == "`":
                end = segment.find("`", j + 1)
                j = len(segment) if end < 0 else end + 1
                continue
            if ch == "(":
                # A compound assignment or substitution word keeps
                # its parentheses; a subshell is an operator.
                word = segment[start:j]
                if parens or braces or word.endswith(("=", "+", "$")):
                    parens += 1
                    j += 1
                    continue
                break
            if ch == ")":
                if not parens:
                    break
                parens -= 1
                j += 1
                continue
            if ch == "{":
                braces += 1
                j += 1
                continue
            if ch == "}":
                if not braces:
                    break
                braces -= 1
                j += 1
                continue
            if not parens and not braces and ch in " \t;|&<>":
                break
            j += 1
        tokens.append(("target" if target_next else "word", segment[start:j]))
        target_next = False
    return tokens


def _shell_subscript_decline(segment):
    """True when a segment ends in a subscript assignment word.

    Only a plain assignment statement reads a[i<<j]=x with an
    arithmetic subscript: keywords, assignment prefixes, and
    redirections may precede it, a command word may not. After
    declare and its kin the same text is a heredoc redirection.
    """
    tokens = _shell_segment_tokens(segment)
    # A case body starts after the pattern close.
    if tokens and tokens[0] == ("word", "case"):
        for index in range(len(tokens) - 1, -1, -1):
            if tokens[index] == ("op", ")"):
                tokens = tokens[index + 1 :]
                break
    index = 0
    while index < len(tokens):
        kind, text = tokens[index]
        if kind in ("redir", "target"):
            index += 1
            continue
        if kind == "word" and text in SHELL_KEYWORDS:
            index += 1
            if text == "time":
                while index < len(tokens) and tokens[index][1] in (
                    "-p",
                    "--",
                ):
                    index += 1
            continue
        if kind == "word" and SHELL_ASSIGN_WORD.fullmatch(text):
            index += 1
            continue
        if (
            kind == "word"
            and index == len(tokens) - 1
            and SHELL_SUBSCRIPT_WORD.match(text)
        ):
            # An unclosed subscript: a[i with the << inside it.
            depth = 0
            quoted = None
            for ch in text:
                if quoted:
                    if ch == quoted:
                        quoted = None
                elif ch in "'\"":
                    quoted = ch
                elif ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
            return depth > 0
        return False
    return False


def _shell_heredoc_context(line, i):
    """Context of a shell << at i as (decline, close).

    The prefix lexes with quote and substitution state, so a
    quoted (( or [[ opens nothing and a heredoc inside a command
    substitution nested in arithmetic, test, or parameter
    context is a heredoc. Decline means the << is a shift, a
    comparison, or a subscript operator. Close is the command
    substitution or backtick close that can end the heredoc
    after its marker, or None.
    """
    # Each frame: kind, segment start, command position, first
    # command word, word start, redirection target pending, and
    # the close for an arithmetic frame.
    stack = [
        {
            "kind": "root",
            "seg": 0,
            "at_cmd": True,
            "first": None,
            "word": None,
            "target": False,
            "close": None,
            "last": None,
            "brace_ok": False,
        }
    ]

    def push(kind, seg=None, at_cmd=None, close=None):
        frame = stack[-1]
        stack.append(
            {
                "kind": kind,
                "seg": frame["seg"] if seg is None else seg,
                "at_cmd": frame["at_cmd"] if at_cmd is None else at_cmd,
                "first": frame["first"],
                "word": None,
                "target": False,
                "close": close,
                "last": None,
                "brace_ok": False,
            }
        )

    def end_word(j, redir=False):
        frame = stack[-1]
        if frame["word"] is None:
            return
        text = line[frame["word"] : j]
        frame["word"] = None
        if frame["target"]:
            frame["target"] = False
            return
        if redir and text.isdigit():
            return
        if frame["kind"] not in ("root", "cmdsub", "paren", "brace", "backtick"):
            return
        if frame["at_cmd"]:
            if text in SHELL_KEYWORDS:
                if text == "function":
                    frame["brace_ok"] = True
            elif text in ("-p", "--") and frame["last"] == "time":
                pass
            elif SHELL_ASSIGN_WORD.fullmatch(text):
                pass
            else:
                frame["at_cmd"] = False
                if frame["first"] is None:
                    frame["first"] = text
        elif frame["first"] is None:
            frame["first"] = text
        frame["last"] = text

    def start_word(j):
        frame = stack[-1]
        if frame["word"] is None:
            frame["word"] = j

    j = 0
    while j < i:
        frame = stack[-1]
        kind = frame["kind"]
        ch = line[j]
        if kind == "dq":
            if ch == '"':
                stack.pop()
                j += 1
            elif ch == "\\" and j + 1 < len(line) and line[j + 1] in '$`"\\':
                j += 2
            elif line.startswith("$((", j):
                push("arith", at_cmd=False, close="))")
                j += 3
            elif line.startswith("$(", j):
                push("cmdsub", seg=j + 2, at_cmd=True)
                stack[-1]["first"] = None
                j += 2
            elif ch == "`":
                push("backtick", seg=j + 1, at_cmd=True)
                stack[-1]["first"] = None
                j += 1
            else:
                j += 1
            continue
        if ch in " \t":
            end_word(j)
            j += 1
            continue
        if ch == "\\":
            start_word(j)
            j += 2
            continue
        if ch == "'":
            start_word(j)
            if j and line[j - 1] == "$":
                j += 1
                while j < i and line[j] != "'":
                    j += 2 if line[j] == "\\" else 1
                j += 1
            else:
                end = line.find("'", j + 1)
                j = i if end < 0 else end + 1
            continue
        if ch == '"':
            start_word(j)
            push("dq", at_cmd=False)
            j += 1
            continue
        if ch == "`":
            if kind == "backtick":
                end_word(j)
                stack.pop()
            else:
                start_word(j)
                push("backtick", seg=j + 1, at_cmd=True)
                stack[-1]["first"] = None
            j += 1
            continue
        if ch == "$":
            start_word(j)
            if line.startswith("$((", j):
                push("arith", at_cmd=False, close="))")
                j += 3
            elif line.startswith("$(", j):
                push("cmdsub", seg=j + 2, at_cmd=True)
                stack[-1]["first"] = None
                j += 2
            elif line.startswith("${", j):
                push("param", at_cmd=False)
                j += 2
            elif line.startswith("$[", j):
                push("arith", at_cmd=False, close="]")
                j += 2
            else:
                j += 1
            continue
        if ch == "#" and frame["word"] is None and kind in (
            "root",
            "cmdsub",
            "paren",
            "brace",
            "backtick",
            "compound",
        ):
            # The << sits in a comment, not in code.
            return True, None
        if line.startswith("((", j) and frame["at_cmd"] and kind in (
            "root",
            "cmdsub",
            "paren",
            "brace",
            "backtick",
        ) and _shell_arith_ahead(line, j):
            end_word(j)
            push("arith", at_cmd=False, close="))")
            j += 2
            continue
        if (
            line.startswith("[[", j)
            and frame["at_cmd"]
            and kind in ("root", "cmdsub", "paren", "brace", "backtick")
            and (j + 2 >= len(line) or line[j + 2] in " \t(!")
        ):
            end_word(j)
            push("test", at_cmd=False)
            j += 2
            continue
        if line.startswith("]]", j) and kind == "test":
            end_word(j)
            stack.pop()
            j += 2
            continue
        if ch == "]" and kind == "arith" and frame["close"] == "]":
            end_word(j)
            stack.pop()
            j += 1
            continue
        if ch == ")":
            if kind == "arith" and frame["close"] == "))" and line.startswith(
                "))", j
            ):
                end_word(j)
                stack.pop()
                j += 2
                continue
            end_word(j)
            if kind in ("paren", "cmdsub", "compound"):
                stack.pop()
                if kind == "paren":
                    stack[-1]["brace_ok"] = True
            j += 1
            continue
        if ch == "}":
            end_word(j)
            if kind in ("param", "brace"):
                stack.pop()
            else:
                start_word(j)
            j += 1
            continue
        if ch == "{":
            if (
                frame["word"] is None
                and kind in ("root", "cmdsub", "paren", "brace", "backtick")
                and (frame["at_cmd"] or frame["brace_ok"])
                and j + 1 < len(line)
                and line[j + 1] in " \t;"
            ):
                push("brace", seg=j + 1, at_cmd=True)
                stack[-1]["first"] = None
            else:
                start_word(j)
            j += 1
            continue
        if ch == "(":
            word = (
                line[frame["word"] : j] if frame["word"] is not None else ""
            )
            if (
                kind in ("root", "cmdsub", "paren", "brace", "backtick")
                and re.fullmatch(r"[A-Za-z_]\w*\+?=", word)
                and (frame["at_cmd"] or frame["first"] in SHELL_BUILTINS)
            ):
                push("compound", at_cmd=False)
            elif kind in ("root", "cmdsub", "paren", "brace", "backtick"):
                end_word(j)
                push("paren", seg=j + 1, at_cmd=True)
                stack[-1]["first"] = None
                frame["target"] = False
            else:
                end_word(j)
                push("paren", at_cmd=False)
            j += 1
            continue
        if ch in ";&|":
            if kind in ("root", "cmdsub", "paren", "brace", "backtick"):
                if line.startswith(("&>>", "&>"), j):
                    end_word(j, redir=True)
                    frame["target"] = True
                    j += 3 if line.startswith("&>>", j) else 2
                    continue
                end_word(j)
                operator = re.match(r";;&|;;|;&|&&|\|\||\|&|[;&|]", line[j:])
                j += operator.end()
                frame["seg"] = j
                frame["at_cmd"] = True
                frame["first"] = None
                frame["target"] = False
                frame["brace_ok"] = False
            else:
                end_word(j)
                j += 2 if line.startswith(("&&", "||"), j) else 1
            continue
        if ch in "<>":
            end_word(j, redir=True)
            if kind in ("arith", "test", "param", "compound"):
                operator = re.match(r"<<<|<<|>>|<=|>=|<>|[<>]", line[j:])
                j += operator.end()
            else:
                operator = re.match(r"<<<|<<|>>|<>|>&|<&|>\||[<>]", line[j:])
                frame["target"] = True
                j += operator.end()
            continue
        start_word(j)
        j += 1

    close = None
    blocked = False
    for frame in reversed(stack[1:]):
        kind = frame["kind"]
        if kind in ("cmdsub", "backtick"):
            if not blocked:
                close = ")" if kind == "cmdsub" else "`"
            break
        if kind in ("arith", "test", "param", "compound"):
            return True, None
        if kind in ("paren", "brace"):
            blocked = True
    seg = 0
    for frame in reversed(stack):
        if frame["kind"] in ("root", "cmdsub", "paren", "brace", "backtick"):
            seg = frame["seg"]
            break
    if _shell_subscript_decline(line[seg:i]):
        return True, None
    return False, close




def _lt_run(line, i):
    """Length of the < run at i; 0 when i is inside a run.

    A run is one operator sequence: consuming it whole stops a
    declined prefix from leaving a suffix that lexes as a heredoc.
    """
    if i and line[i - 1] == "<":
        return 0
    j = i
    while j < len(line) and line[j] == "<":
        j += 1
    return j - i


def _quoted_segment(line, i):
    """Quote-removed text and end index for a quoted segment at i."""
    if line[i] == "'":
        end = line.find("'", i + 1)
        if end < 0:
            return None
        return line[i + 1 : end], end + 1
    # Double quotes: backslash keeps its meaning only before
    # $, `, ", \, and newline.
    text = []
    j = i + 1
    while j < len(line):
        ch = line[j]
        if ch == '"':
            return "".join(text), j + 1
        if ch == "\\" and j + 1 < len(line) and line[j + 1] in '$`"\\':
            text.append(line[j + 1])
            j += 2
            continue
        text.append(ch)
        j += 1
    return None


def _ansi_c_segment(line, i):
    """Decoded text and end index for a dollar-quoted segment at i."""
    escapes = {
        "a": "\a",
        "b": "\b",
        "e": "\x1b",
        "f": "\f",
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "v": "\v",
        "\\": "\\",
        "'": "'",
        '"': '"',
    }
    text = []
    j = i + 2
    while j < len(line):
        ch = line[j]
        if ch == "'":
            return "".join(text), j + 1
        if ch == "\\" and j + 1 < len(line):
            nxt = line[j + 1]
            if nxt in escapes:
                text.append(escapes[nxt])
                j += 2
                continue
            if nxt == "x":
                digits = ""
                k = j + 2
                while (
                    k < len(line)
                    and len(digits) < 2
                    and line[k] in "0123456789abcdefABCDEF"
                ):
                    digits += line[k]
                    k += 1
                if digits:
                    text.append(chr(int(digits, 16)))
                    j = k
                    continue
            text.append(nxt)
            j += 2
            continue
        text.append(ch)
        j += 1
    return None


def _shell_heredoc_word(line, i, stop_backtick=False):
    """Delimiter word at i as (marker, width), or None.

    The delimiter is a shell word with quote removal and no
    expansion: a quoted segment, an escaped character, and a
    dollar sign are literal marker text. An unquoted
    metacharacter ends the word.
    """
    marker = []
    j = i
    while j < len(line):
        ch = line[j]
        if ch in " \t;|&<>()":
            break
        if ch == "`" and stop_backtick:
            # The backtick closes the substitution, not the word.
            break
        if ch == "\\":
            if j + 1 >= len(line):
                return None
            marker.append(line[j + 1])
            j += 2
            continue
        if ch in "'\"":
            segment = _quoted_segment(line, j)
            if segment is None:
                return None
            text, j = segment
            marker.append(text)
            continue
        if ch == "$" and j + 1 < len(line) and line[j + 1] == "'":
            segment = _ansi_c_segment(line, j)
            if segment is None:
                return None
            text, j = segment
            marker.append(text)
            continue
        if ch == "$" and j + 1 < len(line) and line[j + 1] == '"':
            segment = _quoted_segment(line, j + 1)
            if segment is None:
                return None
            text, j = segment
            marker.append(text)
            continue
        if ch == "$" and j + 1 < len(line) and line[j + 1] in "({":
            close = ")" if line[j + 1] == "(" else "}"
            depth = 0
            k = j + 1
            while k < len(line):
                if line[k] == line[j + 1]:
                    depth += 1
                elif line[k] == close:
                    depth -= 1
                    if depth == 0:
                        break
                k += 1
            if k >= len(line):
                return None
            marker.append(line[j : k + 1])
            j = k + 1
            continue
        if ch == "`":
            end = line.find("`", j + 1)
            if end < 0:
                return None
            marker.append(line[j : end + 1])
            j = end + 1
            continue
        marker.append(ch)
        j += 1
    if j == i:
        return None
    return "".join(marker), j - i


def _heredoc_at(lang, family, line, i, prev):
    """Heredoc opener at i as (frame, width, queue), or None.

    A queued heredoc starts its literal lines after the opener line;
    a PHP or HCL heredoc takes the rest of its opener line as well.
    A frame of None consumes width as an operator with no literal
    lines: a here-string, or a < run with no heredoc form.
    """
    run = _lt_run(line, i)
    if family == "slash" and lang == "php":
        if run >= 4:
            # A shift by a heredoc is five characters, two shifts
            # seven; other runs of four or more have no heredoc form.
            if (
                run % 2 == 1
                and prev == "operand"
                and HEREDOC_PATTERNS["php"].match(line, i + run - 3)
            ):
                return None
            return None, run, False
        match = HEREDOC_PATTERNS["php"].match(line, i)
        if match:
            frame = {
                "t": "heredoc",
                "marker": match.group(2),
                "strip": "space",
                "rest": True,
            }
            return frame, match.end() - i, False
        if run == 3:
            return None, run, False
        return None
    if family == "slash" and lang == "tf":
        if run >= 3:
            return None, run, False
        match = HEREDOC_PATTERNS["tf"].match(line, i)
        if match:
            frame = {
                "t": "heredoc",
                "marker": match.group(1),
                "strip": "space",
                "rest": True,
            }
            return frame, match.end() - i, False
        return None
    if family != "hash":
        return None
    if lang == "rb":
        if run >= 3:
            # Append plus heredoc is four characters; other
            # runs of three or more have no heredoc form.
            if (
                run == 4
                and prev == "operand"
                and HEREDOC_PATTERNS["rb"].match(line, i + 2)
            ):
                return None
            return None, run, False
        match = HEREDOC_PATTERNS["rb"].match(line, i)
        if not match:
            return None
        modifier, quote, marker = match.groups()
        if prev == "operand" and not modifier and not quote:
            # arr << ITEM appends; a heredoc marker sits in a
            # value position, or carries a modifier or quotes.
            return None
        strip = "space" if modifier else "exact"
        frame = {"t": "heredoc", "marker": marker, "strip": strip, "rest": False}
        return frame, match.end() - i, True
    if lang == "pl":
        if run >= 3:
            # A shift by a heredoc is four characters; other runs
            # of three or more have no heredoc form.
            if (
                run == 4
                and prev == "operand"
                and HEREDOC_PATTERNS["pl"].match(line, i + 2)
            ):
                return None
            return None, run, False
        match = HEREDOC_PATTERNS["pl"].match(line, i)
        if not match:
            return None
        modifier, quote, quoted, escaped, bare = match.groups()
        marker = quoted or escaped or bare
        if prev == "operand" and not modifier and not quote and not escaped:
            return None
        strip = "space" if modifier else "exact"
        frame = {"t": "heredoc", "marker": marker, "strip": strip, "rest": False}
        return frame, match.end() - i, True
    if lang in SHELL_HASH_LANGS or lang == "fish":
        if run >= 3:
            # A here-string is one operator; its word is not a
            # heredoc marker. Fish has no heredoc form.
            return None, run, False
        if lang == "fish" or run != 2:
            return None
        # A recipe, RUN, or shell line lexes by shell context.
        # Other lines of the shell-shaped types are not shell:
        # an unclosed ((, [[, ${, or $[ there is literal text,
        # and a subscript assignment shape declines as before.
        stripped = line.lstrip()
        shell_line = (
            lang in ("sh", "spec")
            or (lang == "mk" and line.startswith("\t"))
            or (lang == "just" and line[:1] in (" ", "\t"))
            or (
                lang == "dockerfile"
                and re.match(
                    r"(?:RUN|CMD|ENTRYPOINT|COPY|ADD)\b",
                    stripped,
                    re.IGNORECASE,
                )
            )
        )
        close = None
        if shell_line:
            decline, close = _shell_heredoc_context(line, i)
            if decline:
                return None
        else:
            prefix = line[:i]
            if prefix.count("((") > prefix.count("))"):
                return None
            if prefix.count("[[") > prefix.count("]]"):
                return None
            if prefix.count("${") > prefix.count("}"):
                return None
            if prefix.count("$[") > prefix.count("]"):
                return None
            segment = re.split(r"[;|&(){}]", prefix)[-1]
            if re.match(
                r"\s*(?:(?:do|then|else|time)\s+)*[A-Za-z_]\w*\[[^\]]*$",
                segment,
            ):
                return None
        j = i + 2
        strip = "exact"
        if j < len(line) and line[j] == "-":
            strip = "tabs"
            j += 1
        while j < len(line) and line[j] in " \t":
            j += 1
        word = _shell_heredoc_word(line, j, stop_backtick=close == "`")
        if word is None:
            return None
        marker, width = word
        if lang in ("mk", "just"):
            # Recipe indentation is stripped before the shell
            # reads the terminator line.
            strip = "space"
        frame = {
            "t": "heredoc",
            "marker": marker,
            "strip": strip,
            "rest": False,
            "close": close,
        }
        if lang == "dockerfile" and line.lstrip().upper().startswith("RUN"):
            frame["shell"] = True
            frame["shell_state"] = {}
        return frame, j + width - i, True
    return None


def _hash_comment_at(lang, line, i):
    """True when a # at i starts a comment in this hash language."""
    if i == 0 and line.startswith("#!"):
        return False
    if lang in HASH_ANY_LANGS:
        return True
    if lang == "ignore":
        # A leading-space line is a pattern, not a comment.
        return i == 0
    if lang in HASH_LINE_LANGS:
        if not line[:i].strip():
            return True
        if lang == "dockerfile":
            head = line.strip().split(None, 1)
            if head and head[0].upper() in ("RUN", "CMD", "ENTRYPOINT"):
                rest = head[1].lstrip() if len(head) > 1 else ""
                while rest.startswith("--"):
                    parts = rest.split(None, 1)
                    rest = parts[1].lstrip() if len(parts) > 1 else ""
                # Exec form is a JSON array; a shell bracket is not.
                if not re.match(r'\[\s*"', rest):
                    return i == 0 or line[i - 1] in " \t;|&()<>"

        return False
    if lang == "yaml":
        return i == 0 or line[i - 1] in " \t"
    # Shell-shaped token rule: # opens a comment at a word boundary.
    return i == 0 or line[i - 1] in " \t;|&()<>"


PHP_OPEN = re.compile(r"<\?(?:php(?=[ \t\r]|$)|=)")


def _lex_line(line, family, lang, state):
    """Comment segments on one line; state carries spans across lines.

    The stack holds block comments, string literals with their
    interpolation frames, heredocs, and JSX text. Code scanning is
    language-tagged, so each literal form lexes by its own rules and
    a comment marker inside a literal stays literal text.
    """
    stack = state.setdefault("stack", [])
    heredocs = state.setdefault("heredocs", [])
    segments = []
    if lang == "mk" and not stack and not heredocs:
        # A define body is literal text, not comments.
        if state.get("mk_define"):
            if line.strip() == "endef" or line.strip().startswith("endef #"):
                state["mk_define"] = False
                if "#" in line:
                    segments.append(line.split("#", 1)[1])
            return segments, state
        if re.match(r" *define[ \t]+\S", line):
            state["mk_define"] = True
            if "#" in line:
                segments.append(line.split("#", 1)[1])
            return segments, state
    if heredocs and (not stack or stack[-1]["t"] in ("interp", "jsx_expr")):
        stack.append(heredocs.pop(0))
    if not line:
        # A blank line inside a block comment is a blank comment line.
        if stack and stack[-1]["t"] in ("block", "block_end", "block_line"):
            return [""], state
        if stack and stack[-1]["t"] == "heredoc" and not stack[-1]["marker"]:
            # An empty delimiter ends at the blank line.
            stack.pop()
            state["prev"] = "operand"
        return segments, state
    if family == "roff":
        # A \" escape starts a comment to the end of the line,
        # at the line start (.\" and '\") and mid-line alike.
        at = line.find('\\"')
        if at >= 0:
            return [line[at + 2 :]], state
        return segments, state
    i = 0
    while i < len(line):
        top = stack[-1] if stack else None
        if top is not None and top["t"] == "eof":
            return segments, state
        if top is not None and top["t"] == "heredoc":
            if i != 0:
                return segments, state
            marker = top["marker"]
            close = top.get("close")
            closed = False
            if top["strip"] in ("exact", "tabs"):
                # Trailing whitespace in the marker is significant:
                # <<'EOF ' ends at a line carrying the space, and
                # only a marker without it tolerates trailing
                # whitespace on the terminator line. Inside a
                # command substitution the close after the marker
                # ends the heredoc and the rest of the line is code.
                if top["strip"] == "tabs":
                    base = line.lstrip("\t")
                    offset = len(line) - len(base)
                else:
                    base = line
                    offset = 0
                rest_at = offset + len(marker)
                matched = base == marker
                if not matched and close and base.startswith(marker):
                    tail = re.match(
                        r"[ \t]*" + re.escape(close), base[len(marker) :]
                    )
                    if tail:
                        matched = True
                        closed = True
                        rest_at += tail.end()
                if not matched and marker == marker.rstrip():
                    matched = base.rstrip() == marker
            else:
                stripped = line.lstrip()
                rest_at = len(line) - len(stripped) + len(marker)
                matched = stripped.startswith(marker) and (
                    len(stripped) == len(marker)
                    or not (
                        stripped[len(marker)].isalnum()
                        or stripped[len(marker)] == "_"
                    )
                )
            if not matched:
                if top.get("shell"):
                    shell_segments, _ = _lex_line(
                        line, "hash", "sh", top["shell_state"]
                    )
                    segments.extend(shell_segments)
                return segments, state
            stack.pop()
            state["prev"] = "operand"
            if closed:
                # The close consumed the substitution opener; an
                # interpolation frame for it is done as well.
                if (
                    stack
                    and stack[-1]["t"] == "interp"
                    and stack[-1].get("close") == close
                ):
                    stack.pop()
                i = rest_at
                continue
            if not top["rest"]:
                return segments, state
            i = rest_at
            continue
        if top is not None and top["t"] == "block_scalar":
            if i != 0:
                return segments, state
            if not line.strip():
                return segments, state
            indent = len(line) - len(line.lstrip(" "))
            if indent > top["indent"]:
                if top.get("shell"):
                    if "content_indent" not in top:
                        top["content_indent"] = indent
                    shell_segments, _ = _lex_line(
                        line[top["content_indent"] :],
                        "hash",
                        "sh",
                        top["shell_state"],
                    )
                    segments.extend(shell_segments)
                return segments, state
            stack.pop()
            continue
        if top is not None and top["t"] == "block_line":
            if i == 0 and line.startswith(top["end"]):
                stack.pop()
                return segments, state
            segments.append(line)
            return segments, state
        if top is not None and top["t"] == "block":
            start = i
            while i < len(line):
                if top["nest"] and line.startswith("/*", i):
                    top["depth"] += 1
                    i += 2
                elif line.startswith("*/", i):
                    top["depth"] -= 1
                    if top["depth"] == 0:
                        segments.append(line[start:i])
                        stack.pop()
                        i += 2
                        break
                    i += 2
                else:
                    i += 1
            else:
                segments.append(line[start:])
                return segments, state
            continue
        if top is not None and top["t"] == "block_end":
            end = line.find(top["end"], i)
            if end < 0:
                segments.append(line[i:])
                return segments, state
            segments.append(line[i:end])
            stack.pop()
            i = end + len(top["end"])
            continue
        if top is not None and top["t"] == "str":
            frame = top
            j = i
            continued = False
            while j < len(line):
                if frame["brace_escape"] and line[j : j + 2] in ("{{", "}}"):
                    j += 2
                    continue
                if frame["double_dollar"] and line[j : j + 2] in ("$$", "%%"):
                    j += 2
                    continue
                opener = None
                for candidate in frame["interps"]:
                    if line.startswith(candidate, j):
                        opener = candidate
                        break
                if opener is not None and opener.startswith("\\"):
                    stack.append(
                        {
                            "t": "interp",
                            "open": frame["open"],
                            "close": frame["close"],
                            "depth": 0,
                        }
                    )
                    i = j + len(opener)
                    state["prev"] = "operator"
                    break
                if frame["esc"] and line[j] == "\\":
                    if j == len(line) - 1:
                        continued = True
                    j += 2
                    continue
                if opener is not None:
                    # A $( substitution closes with ), a ${ with }.
                    if opener == "$(":
                        open_, close = "(", ")"
                    elif opener == "`":
                        open_, close = "`", "`"
                    else:
                        open_, close = frame["open"], frame["close"]
                    stack.append(
                        {
                            "t": "interp",
                            "open": open_,
                            "close": close,
                            "depth": 0,
                        }
                    )
                    i = j + len(opener)
                    state["prev"] = "operator"
                    break
                if frame["pair"] and line.startswith(frame["pair"][0], j):
                    frame["pair_depth"] += 1
                    j += len(frame["pair"][0])
                    continue
                if (
                    frame["pair"]
                    and frame["pair_depth"] > 0
                    and line.startswith(frame["pair"][1], j)
                ):
                    frame["pair_depth"] -= 1
                    j += len(frame["pair"][1])
                    continue
                if frame["regex"] and line[j] == "[":
                    frame["in_class"] = True
                    j += 1
                    continue
                if frame["regex"] and line[j] == "]" and frame["in_class"]:
                    if j == i or line[j - 1] not in "[^":
                        frame["in_class"] = False
                    j += 1
                    continue
                if not frame["in_class"] and line.startswith(frame["end"], j):
                    if frame["double_end"] and line.startswith(frame["end"] * 2, j):
                        j += 2 * len(frame["end"])
                        continue
                    stack.pop()
                    i = j + len(frame["end"])
                    state["prev"] = "operand"
                    if frame["then"] == "same":
                        stack.append(
                            _string_frame(frame["end"], multi=True)
                        )
                    elif frame["then"] == "paired" and i < len(line):
                        delimiter = line[i]
                        if not (delimiter.isalnum() or delimiter in "_ \t"):
                            end = PAIRED_DELIMITERS.get(delimiter, delimiter)
                            pair = (
                                (delimiter, end)
                                if delimiter in PAIRED_DELIMITERS
                                else None
                            )
                            stack.append(
                                _string_frame(
                                    end, multi=True, pair=pair
                                )
                            )
                            i += 1
                    break
                j += 1
            else:
                if not frame["multi"] and not continued:
                    stack.pop()
                return segments, state
            continue
        if top is not None and top["t"] == "jsx_text":
            j = i
            while j < len(line):
                if line[j] == "{":
                    stack.append({"t": "jsx_expr", "depth": 0})
                    i = j + 1
                    state["prev"] = "operator"
                    break
                if line[j] == "<" and j + 1 < len(line):
                    following = line[j + 1]
                    if following == "/":
                        end = line.find(">", j)
                        stack.pop()
                        state["prev"] = "operand"
                        if end < 0:
                            return segments, state
                        i = end + 1
                        break
                    if following.isalpha() or following == ">":
                        stack.append({"t": "jsx_tag"})
                        i = j + 1
                        break
                j += 1
            else:
                return segments, state
            continue
        if top is not None and top["t"] == "jsx_tag":
            ch = line[i]
            if ch in " \t":
                i += 1
                continue
            if ch == ",":
                # A generic parameter list, not an element.
                stack.pop()
                state["prev"] = "operator"
                continue
            if line.startswith("/>", i):
                stack.pop()
                state["prev"] = "operand"
                i += 2
                continue
            if ch == ">":
                stack.pop()
                stack.append({"t": "jsx_text"})
                i += 1
                continue
            if ch == "{":
                stack.append({"t": "jsx_expr", "depth": 0})
                state["prev"] = "operator"
                i += 1
                continue
            if ch in "\"'":
                stack.append(_string_frame(ch, esc=False, multi=True))
                i += 1
                continue
            word = IDENTIFIER.match(line, i)
            if word:
                if word.group(0) == "extends" and top.get("words", 0) == 1:
                    stack.pop()
                    state["prev"] = "operator"
                    continue
                top["words"] = top.get("words", 0) + 1
                i = word.end()
                continue
            i += 1
            continue
        if lang == "php" and not stack and state.get("php_html", True):
            # Inline HTML outside <?php ?> is output text.
            opener = PHP_OPEN.search(line, i)
            if not opener:
                return segments, state
            state["php_html"] = False
            state["prev"] = "operator"
            i = opener.end()
            continue
        if family == "xml":
            # Only <!-- --> is a comment. CDATA, processing
            # instructions, declarations, and quoted attribute
            # values are literal text. Quotes delimit only inside
            # a tag or a declaration; a quote in element text is
            # text and does not hide a following comment.
            if top is not None and top["t"] in ("xml_tag", "xml_decl"):
                if line[i] in "\"'":
                    stack.append(
                        _string_frame(line[i], esc=False, multi=True)
                    )
                    i += 1
                    continue
                if top["t"] == "xml_decl":
                    if line.startswith("<!--", i):
                        # A comment inside a DTD internal subset.
                        stack.append({"t": "block_end", "end": "-->"})
                        i += 4
                        continue
                    if line.startswith("<!", i):
                        # A nested declaration in the subset ends
                        # at its own >, quoted > included.
                        stack.append({"t": "xml_decl"})
                        i += 2
                        continue
                if line[i] == ">":
                    stack.pop()
                    i += 1
                    continue
                i += 1
                continue
            if line.startswith("<!--", i):
                stack.append({"t": "block_end", "end": "-->"})
                i += 4
                continue
            if line.startswith("<![CDATA[", i):
                stack.append(_string_frame("]]>", esc=False, multi=True))
                i += 9
                continue
            if line.startswith("<?", i):
                stack.append(_string_frame("?>", esc=False, multi=True))
                i += 2
                continue
            if line.startswith("<!", i):
                stack.append({"t": "xml_decl"})
                i += 2
                continue
            if line[i] == "<" and i + 1 < len(line) and (
                line[i + 1].isalpha() or line[i + 1] in "_/"
            ):
                stack.append({"t": "xml_tag"})
                i += 1
                continue
            i += 1
            continue
        # Code scanning: the stack is empty, or an interpolation or
        # JSX expression frame is on top.
        ch = line[i]
        if ch in " \t\r":
            i += 1
            continue
        if top is not None and top["t"] in ("interp", "jsx_expr"):
            close = top.get("close", "}")
            open_ = top.get("open", "{")
            if line.startswith(close, i):
                if top["depth"] == 0:
                    stack.pop()
                    i += len(close)
                    state["prev"] = "operand"
                    continue
                top["depth"] -= 1
                i += len(close)
                state["prev"] = "operand"
                continue
            if line.startswith(open_, i):
                top["depth"] += 1
                i += len(open_)
                state["prev"] = "operator"
                continue
        if family == "slash":
            if lang == "php" and not stack and line.startswith("?>", i):
                state["php_html"] = True
                i += 2
                continue
            if lang != "css" and line.startswith("//", i):
                rest = line[i + 2 :]
                if lang == "php" and "?>" in rest:
                    # A one-line comment ends at the closing tag.
                    before = rest.split("?>", 1)[0]
                    segments.append(re.sub(r"^[/!] ?", "", before))
                    state["php_html"] = True
                    i += 2 + len(before) + 2
                    continue
                # /// and //! doc markers leave one residue character.
                segments.append(re.sub(r"^[/!] ?", "", rest))
                return segments, state
            if lang != "zig" and line.startswith("/*", i):
                stack.append(
                    {
                        "t": "block",
                        "depth": 1,
                        "nest": lang in NESTED_BLOCK_LANGS,
                    }
                )
                i += 2
                continue
            if i == 0 and lang in JS_LANGS and line.startswith("#!"):
                return segments, state
            if lang in HASH_COMMENT_SLASH_LANGS and ch == "#":
                # A PHP attribute #[Name] is code, not a comment.
                attribute = (
                    lang == "php"
                    and line.startswith("#[", i)
                    and i + 2 < len(line)
                    and (line[i + 2].isalpha() or line[i + 2] in "_\\")
                )
                if not attribute:
                    rest = line[i + 1 :]
                    if lang == "php" and "?>" in rest:
                        before = rest.split("?>", 1)[0]
                        segments.append(before)
                        state["php_html"] = True
                        i += 1 + len(before) + 2
                        continue
                    segments.append(rest)
                    return segments, state
            if lang == "zig" and line.startswith("\\\\", i):
                # A Zig multiline string literal line.
                return segments, state
            if lang == "rust" and ch in "bcr":
                raw = RUST_RAW_STRING.match(line, i)
                boundary = i == 0 or not (
                    line[i - 1].isalnum() or line[i - 1] == "_"
                )
                if raw and boundary:
                    hashes = raw.group(1)
                    stack.append(
                        _string_frame('"' + hashes, esc=False, multi=True)
                    )
                    i = raw.end()
                    continue
            if lang == "cpp" and ch in "uULR":
                raw = CPP_RAW_STRING.match(line, i)
                boundary = i == 0 or not (
                    line[i - 1].isalnum() or line[i - 1] == "_"
                )
                if raw and boundary:
                    stack.append(
                        _string_frame(")" + raw.group(1) + '"', esc=False, multi=True)
                    )
                    i = raw.end()
                    continue
        else:
            if lang == "cmake" and ch == "#":
                bracket = re.match(r"#\[(=*)\[", line[i:])
                if bracket:
                    stack.append(
                        {"t": "block_end", "end": "]" + bracket.group(1) + "]"}
                    )
                    i += bracket.end()
                    continue
            if i == 0 and lang == "rb" and line.startswith("=begin"):
                stack.append({"t": "block_line", "end": "=end"})
                segments.append(line[len("=begin") :])
                return segments, state
            if i == 0 and lang == "pl" and re.match(r"=[A-Za-z]", line):
                if not line.startswith("=cut"):
                    stack.append({"t": "block_line", "end": "=cut"})
                    segments.append(line)
                    return segments, state
            if (
                i == 0
                and lang in ("rb", "pl")
                and line.strip() in ("__END__", "__DATA__")
            ):
                stack.append({"t": "eof"})
                return segments, state
            if lang == "yaml" and ch in "|>":
                opener = re.match(
                    r"[|>](?:[+-][1-9]?|[1-9][+-]?)?[ \t]*(#.*)?$", line[i:]
                )
                before = line[:i].rstrip()
                if opener and before and before[-1] in ":-":
                    indent = len(line) - len(line.lstrip(" "))
                    frame = {"t": "block_scalar", "indent": indent}
                    key = re.search(r"([A-Za-z_-]+)\s*:$", before)
                    shell_keys = {
                        "run",
                        "script",
                        "bash",
                        "sh",
                        "command",
                        "entrypoint",
                        "before_script",
                        "after_script",
                        "pwsh",
                        "powershell",
                    }
                    if key and key.group(1) in shell_keys:
                        frame["shell"] = True
                        frame["shell_state"] = {}
                    stack.append(frame)
                    if opener.group(1):
                        segments.append(opener.group(1)[1:])
                    return segments, state
            if ch == "#" and _hash_comment_at(lang, line, i):
                segments.append(line[i + 1 :])
                return segments, state
            if lang == "systemd" and ch == ";" and not line[:i].strip():
                segments.append(line[i + 1 :])
                return segments, state
            if lang == "conf" and ch == ";":
                # An INI semicolon comment sits at the line start or
                # inline after a value. A semicolon inside a quoted
                # value is string content, handled by the string
                # frame; a semicolon glued to value text on both
                # sides (a;b) is value text.
                before = line[i - 1] if i else ""
                after = line[i + 1] if i + 1 < len(line) else ""
                if not before or before in " \t" or not after or after in " \t":
                    segments.append(line[i + 1 :])
                    return segments, state
            if lang in SHELL_HASH_LANGS or lang in ("fish", "cmake"):
                if ch == "\\" and i + 1 < len(line):
                    i += 2
                    state["prev"] = "operand"
                    continue
        if ch == "<":
            heredoc = _heredoc_at(lang, family, line, i, state.get("prev"))
            if heredoc:
                frame, width, queue = heredoc
                if frame is None:
                    i += width
                    state["prev"] = "operator"
                    continue
                if queue:
                    heredocs.append(frame)
                    i += width
                    state["prev"] = "operand"
                    continue
                stack.append(frame)
                return segments, state
            if (
                family == "slash"
                and lang in JSX_LANGS
                and state.get("prev") != "operand"
                and i + 1 < len(line)
                and (line[i + 1].isalpha() or line[i + 1] == ">")
            ):
                stack.append({"t": "jsx_tag"})
                i += 1
                continue
        if family == "hash" and lang == "cmake" and ch == "[":
            bracket = re.match(r"\[(=*)\[", line[i:])
            if bracket and (i == 0 or line[i - 1] not in "${"):
                stack.append(
                    _string_frame(
                        "]" + bracket.group(1) + "]", esc=False, multi=True
                    )
                )
                i += bracket.end()
                continue
        if family == "hash" and lang == "rb" and ch == "%":
            match = re.match(r"%([qQwWiIrsx])?([^A-Za-z0-9_\s])", line[i:])
            if match and (match.group(1) or state.get("prev") != "operand"):
                letter, delimiter = match.groups()
                end = PAIRED_DELIMITERS.get(delimiter, delimiter)
                pair = (delimiter, end) if delimiter in PAIRED_DELIMITERS else None
                interps = ("#{",) if letter in ("Q", "W", "I", "r", "x", None) else ()
                stack.append(
                    _string_frame(
                        end,
                        multi=True,
                        interps=interps,
                        pair=pair,
                        regex=letter == "r",
                    )
                )
                i += match.end()
                continue
        if family == "hash" and lang == "pl" and (ch.isalpha() or ch == "_"):
            match = re.match(
                r"(qq|qx|qw|qr|q|m|s|tr|y)([^A-Za-z0-9_\s])", line[i:]
            )
            boundary = i == 0 or not (
                line[i - 1].isalnum() or line[i - 1] in "_$@%&"
            )
            if match and boundary:
                operator, delimiter = match.groups()
                end = PAIRED_DELIMITERS.get(delimiter, delimiter)
                pair = (delimiter, end) if delimiter in PAIRED_DELIMITERS else None
                stack.append(
                    _string_frame(
                        end,
                        multi=True,
                        pair=pair,
                        regex=operator in ("qr", "m", "s"),
                        then=(
                            ("paired" if pair else "same")
                            if operator in ("s", "tr", "y")
                            else False
                        ),
                    )
                )
                i += match.end()
                continue
        if family == "slash" and lang == "groovy" and line.startswith("$/", i):
            if state.get("prev") != "operand":
                stack.append(
                    _string_frame("/$", esc=False, multi=True, interps=("${",))
                )
                i += 2
                continue
        if ch == "/":
            regex_langs = JS_LANGS | {"groovy", "awk", "rb", "pl"}
            if lang in regex_langs and state.get("prev") != "operand":
                if lang == "groovy":
                    stack.append(
                        _string_frame("/", multi=True, interps=("${",))
                    )
                elif lang == "rb":
                    stack.append(
                        _string_frame(
                            "/", multi=True, interps=("#{",), regex=True
                        )
                    )
                elif lang == "pl":
                    stack.append(_string_frame("/", multi=True, regex=True))
                else:
                    stack.append(_string_frame("/", regex=True))
                i += 1
                continue
        if ch == '"':
            opened = _double_frame(lang, family, line, i, state.get("prev"))
            if opened:
                frame, width = opened
                stack.append(frame)
                i += width
                continue
        if ch == "'":
            if family == "slash" and lang in CHAR_LANGS:
                char = CHAR_LITERAL.match(line, i)
                if char:
                    i = char.end()
                    state["prev"] = "operand"
                    continue
            else:
                opened = _single_frame(lang, family, line, i, state.get("prev"))
                if opened:
                    frame, width = opened
                    stack.append(frame)
                    i += width
                    continue
        if ch == "`":
            opened = _backtick_frame(lang, family, line, i)
            if opened:
                frame, width = opened
                stack.append(frame)
                i += width
                continue
        word = IDENTIFIER.match(line, i)
        if word:
            if family == "slash" and lang in ("css", "scss"):
                if word.group(0).lower() == "url":
                    rest = line[word.end() :].lstrip()
                    if rest.startswith("("):
                        inner = rest[1:].lstrip()
                        if inner and inner[0] not in "\"'":
                            # An unquoted url token is literal text.
                            interps = ("#{",) if lang == "scss" else ()
                            stack.append(
                                _string_frame(")", interps=interps)
                            )
                            i = len(line) - len(rest) + 1
                            continue
            state["prev"] = (
                "operator" if word.group(0) in OPERATOR_KEYWORDS else "operand"
            )
            i = word.end()
            continue
        number = NUMBER.match(line, i)
        if number:
            state["prev"] = "operand"
            i = number.end()
            continue
        if line.startswith(("++", "--"), i):
            state["prev"] = "operand"
            i += 2
            continue
        state["prev"] = "operand" if ch in ")]}" else "operator"
        i += 1
    return segments, state


def comment_text(line, kind, state):
    """Extract comment text and the lexer state for the next line.

    Every comment segment on the line is returned, joined by a space.
    State spans block comments and multi-line strings, so an edit
    inside an existing literal is judged in context.
    """
    family, _, lang = kind.partition(":")
    # A byte-order mark before a comment is not comment text and
    # does not hide the comment behind it.
    line = line.lstrip("\ufeff")
    segments, state = _lex_line(line, family, lang, state)
    cleaned = []
    for segment in segments:
        text = segment.strip()
        if text == "*" or text.startswith("* "):
            # A block continuation marker is not comment text.
            text = text[1:].strip()
        cleaned.append(text)
    text = " ".join(part for part in cleaned if part)
    if text:
        return text, state
    # A blank comment line joins a wrapped phrase; no comment does not.
    return ("" if segments else None), state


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
        states.append(_copy_state(state))
        text, state = comment_text(line, kind, state)
        texts.append(text)
    cache[path] = (states, texts)
    return cache[path]


_URL_TOKEN = re.compile(r"\b(?:https?|ftp)://\S+")
_UNICODE_HYPHEN = re.compile("[\u2010-\u2015\u2212]")


def _normalize(text):
    text = _UNICODE_HYPHEN.sub("-", text)
    return _URL_TOKEN.sub(" ", text)


def _search_joined(joined):
    """First pattern match in joined comment text, or None.

    A word wrapped with a hyphen joins both ways: "inter- im" is
    "interim" and "red- on-purpose" is "red-on-purpose".
    """
    joined = _normalize(joined)
    variants = [joined]
    if "- " in joined:
        variants.append(joined.replace("- ", ""))
        variants.append(joined.replace("- ", "-"))
    for variant in variants:
        for label, pattern in COMPILED:
            match = pattern.search(variant)
            if match:
                return label, match, variant
    return None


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
    added_nos = {line_no for line_no, _ in added}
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
                seed_chars = 0
                index = line_no - 2
                while (
                    index >= 0
                    and texts[index] is not None
                    and seed_chars < 240
                    and line_no - 2 - index < 128
                ):
                    if texts[index]:
                        seed.append(texts[index])
                        seed_chars += len(texts[index]) + 1
                    index -= 1
                if seed:
                    joined = " ".join(reversed(seed))[-240:]
                    if not _search_joined(joined):
                        pending = (joined, False)
        if states is not None and 1 <= line_no <= len(states):
            text, _ = comment_text(line, kind, _copy_state(states[line_no - 1]))
        else:
            text, stream_state = comment_text(line, kind, stream_state)
        previous_no = line_no
        if text is None:
            pending = None
            continue
        reported = False
        if text:
            found = _search_joined(text)
            if found:
                findings.append((path, line_no, found[0], text))
                reported = True
            if pending is None:
                pending = (text, reported)
            else:
                joined, was_reported = pending
                joined = f"{joined} {text}"[-240:]
                if not was_reported and not reported:
                    # A phrase wrapped across comment lines is one
                    # comment; scan the joined text.
                    found = _search_joined(joined)
                    if found:
                        label, match, variant = found
                        window = variant[
                            max(0, match.start() - 40) : match.end() + 40
                        ]
                        findings.append((path, line_no, label, window))
                        reported = True
                pending = (joined, was_reported or reported)
        # An existing comment line below can complete the phrase.
        if (
            pending is not None
            and not pending[1]
            and texts is not None
            and line_no + 1 not in added_nos
        ):
            below = []
            below_chars = 0
            index = line_no
            while (
                index < len(texts)
                and texts[index] is not None
                and index + 1 not in added_nos
                and below_chars < 240
                and index - line_no < 128
            ):
                if texts[index]:
                    below.append(texts[index])
                    below_chars += len(texts[index]) + 1
                index += 1
            # A below run filling the window leaves no room for
            # the pending text in the joined cap, so it cannot
            # complete the phrase.
            if below and below_chars < 240:
                below_joined = " ".join(below)
                combined = f"{pending[0]} {below_joined}"[-240:]
                if not _search_joined(below_joined):
                    found = _search_joined(combined)
                    if found:
                        label, match, variant = found
                        window = variant[
                            max(0, match.start() - 40) : match.end() + 40
                        ]
                        findings.append((path, line_no, label, window))
                        pending = (combined, True)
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
                if kind is None and line_no == 1 and path:
                    # An added shebang line names the syntax of an
                    # extensionless script when no target content
                    # was available at the file header.
                    kind = comment_kind(path, raw[1:])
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
            lines = contents.get(path) if contents and path else None
            kind = (
                comment_kind(path, lines[0] if lines else None)
                if path
                else None
            )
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
    """Target-file lines for a regular file, or None.

    Invalid UTF-8 scans with replacement characters; skipping the
    file would report clean on text never checked.
    """
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read().splitlines()
    except OSError:
        return None


def _extensionless(path):
    """True when the file name carries no suffix to classify by."""
    return path.rsplit("/", 1)[-1].rfind(".") <= 0


def _tree_entries(ref):
    """Path to (mode, oid) for every entry in a tree, or {}."""
    result = subprocess.run(
        ["git", "ls-tree", "-r", "-z", ref],
        capture_output=True,
        text=True,
        errors="replace",
    )
    if result.returncode != 0:
        return {}
    entries = {}
    for entry in result.stdout.split("\0"):
        meta, tab, path = entry.partition("\t")
        fields = meta.split()
        if tab and len(fields) == 3:
            entries[path] = (fields[0], fields[2])
    return entries


def _blob_lines(entries, path):
    """Committed lines for a regular file in a tree, or None.

    A symlink or gitlink entry is not a regular file; its blob is
    a link target or a commit id, not comment-bearing text.
    """
    entry = entries.get(path)
    if entry is None or entry[0] not in ("100644", "100755"):
        return None
    result = subprocess.run(
        ["git", "cat-file", "blob", entry[1]],
        capture_output=True,
        text=True,
        errors="replace",
    )
    if result.returncode != 0:
        return None
    return result.stdout.splitlines()


def _contents_for(diff, ref=None):
    """Target-file lines for every path named by a diff.

    With a ref, lines come from that committed tree, so lexical
    state for a committed diff is the committed state and a dirty
    worktree cannot change it in either direction. Without a ref,
    lines come from the worktree, the target of an uncommitted
    diff.
    """
    contents = {}
    seen = set()
    entries = _tree_entries(ref) if ref else {}
    for raw in diff.splitlines():
        if raw.startswith("+++ "):
            path = _diff_path(raw[4:])
            if path and path not in seen:
                seen.add(path)
                if ref:
                    lines = _blob_lines(entries, path)
                else:
                    lines = _read_lines(path)
                if lines is not None:
                    contents[path] = lines
                elif entries.get(path, ("", ""))[0] == "160000":
                    continue
                elif comment_kind(path) is not None or _extensionless(path):
                    # Lexical state comes from the diff alone for
                    # this path; say so instead of scanning narrower
                    # than the diff without a word.
                    print(
                        f"contents not read (symlink or unreadable): {path}",
                        file=sys.stderr,
                    )
    return contents


def _ls_files(args):
    """Tracked or untracked paths, NUL-split so quoted names survive."""
    result = subprocess.run(
        ["git", "ls-files", "-z", *args],
        capture_output=True,
        text=True,
        errors="replace",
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
        errors="replace",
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
    """(diff, contents) scans; committed state from HEAD, the rest
    from the worktree, each diff judged against its own target."""
    if base:
        if base.startswith("-"):
            print(f"invalid --base ref: {base}", file=sys.stderr)
            raise SystemExit(2)
        if set(base) == {"0"}:
            # A push with no prior commit diffs against the parent, if any.
            if not resolvable("HEAD^"):
                diff = git_diff(["4b825dc642cb6eb9a060e54bf8d69288fbee4904", "HEAD"])
                return [(diff, _contents_for(diff, "HEAD"))]
            base = "HEAD^"
        elif not resolvable(base):
            # Fail closed: scanning a narrower diff than asked for
            # would report clean on commits never checked.
            print(f"--base ref does not resolve: {base}", file=sys.stderr)
            raise SystemExit(2)
        diff = git_diff([f"{base}...HEAD"])
        return [(diff, _contents_for(diff, "HEAD"))]
    if not resolvable("origin/main"):
        # Fail closed, as --base does: scanning only uncommitted
        # changes would report clean on commits never checked.
        print("origin/main does not resolve", file=sys.stderr)
        raise SystemExit(2)
    committed = git_diff(["origin/main...HEAD"])
    uncommitted = git_diff(["HEAD"])
    untracked, untracked_contents = untracked_diff()
    return [
        (committed, _contents_for(committed, "HEAD")),
        (uncommitted, _contents_for(uncommitted)),
        (untracked, untracked_contents),
    ]


def untracked_diff():
    """Synthesize an added-file diff for each untracked file."""
    parts = []
    contents = {}
    for path in _ls_files(["--others", "--exclude-standard"]):
        lines = _read_lines(path)
        if lines is None:
            if comment_kind(path) is not None or _extensionless(path):
                print(
                    f"not scanned (symlink or unreadable): {path}",
                    file=sys.stderr,
                )
            continue
        contents[path] = lines
        parts.append(sample_diff(path, lines))
    return "\n".join(parts), contents


def _first_line(path):
    """First line of a regular file, or None when unreadable."""
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.readline().rstrip("\n")
    except OSError:
        return None


def collect_all():
    """Synthesize an added-file diff for every tracked file with a
    known comment syntax, extensionless shebang scripts included."""
    parts = []
    contents = {}
    for path in _ls_files([]):
        if comment_kind(path) is None:
            if not _extensionless(path):
                continue
            first = _first_line(path)
            if first is None:
                print(
                    f"not scanned (symlink or unreadable): {path}",
                    file=sys.stderr,
                )
                continue
            if comment_kind(path, first) is None:
                continue
        lines = _read_lines(path)
        if lines is None:
            print(
                f"not scanned (symlink or unreadable): {path}",
                file=sys.stderr,
            )
            continue
        contents[path] = lines
        parts.append(sample_diff(path, lines))
    return [("\n".join(parts), contents)]


def _diff_header_path(prefix, path):
    """A diff header path, C-quoted as git quotes special names."""
    if all(32 <= ord(ch) < 127 and ch not in '"\\' for ch in path):
        return f"{prefix}/{path}"
    escaped = []
    for byte in f"{prefix}/{path}".encode("utf-8", errors="replace"):
        if byte in (0x22, 0x5C):
            escaped.append("\\" + chr(byte))
        elif byte == 0x09:
            escaped.append("\\t")
        elif byte == 0x0A:
            escaped.append("\\n")
        elif byte == 0x0D:
            escaped.append("\\r")
        elif 32 <= byte < 127:
            escaped.append(chr(byte))
        else:
            escaped.append(f"\\{byte:03o}")
    return '"' + "".join(escaped) + '"'


def sample_diff(path, lines):
    body = "\n".join("+" + line for line in lines)
    old = _diff_header_path("a", path)
    new = _diff_header_path("b", path)
    return (
        f"diff --git {old} {new}\n"
        f"--- {old}\n+++ {new}\n"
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
        ("src/app.js", ["const s = 'x'; // for now"]),
        ("src/app.js", [r"const s = `one \` x`; // for now"]),
        ("src/app.js", ["const s = `x ${y /* for now */} z`;"]),
        ("src/app.js", ["const re = /'/; // for now"]),
        ("src/app.js", ["let q = a / b; // for now"]),
        ("src/app.jsx", ["const el = <p>don't</p>; // for now"]),
        ("src/app.dart", ["var s = 'x'; // for now"]),
        ("src/app.php", ["<?php $x = 1; # for now"]),
        ("src/app.php", ["<?php #[Route('/x')] // for now"]),
        ("src/app.tf", ["x = 1 # for now"]),
        ("src/style.css", ["a { color: red; } /* for now */"]),
        ("src/Main.java", ['String s = """x"""; // for now']),
        ("src/app.cs", ['string s = @"x"; // for now']),
        ("src/app.cpp", [r'auto s = R"tag(x)tag"; // for now']),
        ("src/app.groovy", ["def s = /x/; // for now"]),
        ("src/app.kt", ['val s = """x"""; // for now']),
        ("src/app.swift", ['let s = #"x"#; // for now']),
        ("src/app.php", ["<?php $s = <<<EOT", "body", "EOT; // for now"]),
        ("src/lib.rs", ["fn f<'a>(x: &'a str) {} // for now"]),
        ("src/lib.rs", ["let c = '/'; // for now"]),
        ("config.yml", ["key: 'x' # for now"]),
        ("config.yml", ["key: |", "  body", "next: 1 # for now"]),
        ("scripts/tool.sh", ["cat <<EOF", "body", "EOF", "# for now"]),
        ("scripts/tool.sh", [r"x=$'x' # for now"]),
        ("src/app.rb", ["x = %q{x} # for now"]),
        ("src/app.rb", ["=begin", "for now", "=end"]),
        ("src/app.pl", ["=head1", "for now", "=cut"]),
        ("src/app.pl", ["my $x = q{x}; # for now"]),
        ("justfile", ["x := `echo x` # for now"]),
        ("CMakeLists.txt", ["#[[ for now ]]"]),
        ("config.toml", [r"x = 'a\' # for now"]),
        (".github/workflows/x.yml", ["steps:", "  - run: |", "    # for now"]),
        ("Dockerfile", ["RUN <<EOF", "# for now", "EOF"]),
        ("src/style.scss", ["a { background: url(x.png); } // for now"]),
        ("src/lib.rs", ["// - Remove once upstream merges."]),
        ("src/lib.rs", ["// * Remove once upstream merges."]),
        ("src/lib.rs", ["// > Remove once upstream merges."]),
        ("src/lib.rs", ["// ! Remove once upstream merges."]),
        ("scripts/tool.sh", ["# - Remove once upstream merges."]),
        ("src/lib.rs", ["/* Cache shape.", " * - Remove once upstream merges.", " */"]),
        ("src/lib.rs", ["/* Cache shape.", " * - Previously retries happened.", " */"]),
        ("src/lib.rs", ["// - Previously retries happened."]),
        ("src/lib.rs", ["// * Previously retries happened."]),
        ("src/lib.rs", ["// stop-gap measure"]),
        ("src/lib.rs", ["// stop gap measure"]),
        ("src/lib.rs", ["// a work around for the bug"]),
        ("src/lib.rs", ["// band aid fix"]),
        ("src/lib.rs", ["// follow up to the earlier change"]),
        ("src/lib.rs", ["// For", "//", "// now, keep both."]),
        ("scripts/tool.sh", ["# For", "#", "# now, keep both."]),
        ("src/lib.rs", ["/* For", "", "now */"]),
        ("src/lib.rs", ["/* For", " *", " * now */"]),
        ("src/lib.rs", ["// inter-", "// im shim"]),
        ("src/lib.rs", ["// tempor-", "// ary fix"]),
        ("src/lib.rs", ["// previ-", "// ously this retried"]),
        ("src/lib.rs", ["// hist-", "// orically this retried"]),
        ("src/lib.rs", ["// work-", "// around for the bug"]),
        (".gitignore", ["# for now"]),
        ("src/lib.rs", ["// It used to retry three times."]),
        ("src/lib.rs", ["// The cache used to hold tokens."]),
        ("Makefile", ["x := 'a # for now'"]),
        ("Makefile", ['x := "a # for now"']),
        ("src/app.php", ["<?php $x = 1; // for now ?>"]),
        # Bounded pending-state verb forms.
        ("src/lib.rs", ["// Keep this until upstream merges."]),
        ("src/lib.rs", ["// Keep this until upstream", "// merges."]),
        ("src/lib.rs", ["// Keep both paths until upstream is fixed."]),
        ("src/lib.rs", ["// Red until the crate publishes."]),
        ("src/lib.rs", ["// Failing on purpose."]),
        ("src/lib.rs", ["// Intentionally broken until the fix lands."]),
        ("src/lib.rs", ["// Expected failure until upstream merges."]),
        ("src/lib.rs", ["// Disabled temporarily until the fix lands."]),
        ("src/lib.rs", ["// This will be removed once upstream ships."]),
        ("src/lib.rs", ["// To be removed after the release."]),
        ("src/lib.rs", ["// Remove in the next release."]),
        ("src/lib.rs", ["// Only needed until 0.5.0."]),
        ("src/lib.rs", ["// Remove when the new API is available."]),
        ("src/lib.rs", ["// Once 0.5.0 is out, remove this."]),
        ("src/lib.rs", ["// Pending the upstream fix, keep the pin."]),
        ("src/lib.rs", ["// Waiting on upstream; keep the pin."]),
        ("src/lib.rs", ["// for\u2011now keep both."]),
        ("src/lib.rs", ["// Remove this hack when upstream merges."]),
        ("src/lib.rs", ["// Once upstream merges, remove it."]),
        # Bounded process-story forms.
        ("src/lib.rs", ["// We changed this to retry twice."]),
        ("src/lib.rs", ["// We found that retries were unbounded."]),
        ("src/lib.rs", ["// Added in PR #1234 for the migration."]),
        ("src/lib.rs", ["// Originally the token was cached."]),
        ("src/lib.rs", ["// Before this change, retries were unbounded."]),
        ("src/lib.rs", ["// In an earlier version this retried."]),
        ("src/lib.rs", ["// The old code retried three times."]),
        ("src/lib.rs", ["// New behaviour: retries are bounded."]),
        ("src/lib.rs", ["// Changed to bound the retries."]),
        ("src/lib.rs", ["// As requested in review, cache it."]),
        ("src/lib.rs", ["// A temporary path through the old code."]),
        ("src/lib.rs", ["// Temporary."]),
        ("src/lib.rs", ["// Hack for the missing leaf."]),
        ("src/lib.rs", ["// Quick fix for the missing leaf."]),
        ("src/lib.rs", ["// Dirty hack."]),
        ("src/lib.rs", ["// See https://example.invalid/docs/x for now."]),
        ("Dockerfile", ["RUN echo [x] # for now"]),
        ("Dockerfile", ["ENTRYPOINT echo [x] # for now"]),
        ("config/x.conf", ["# for now"]),
        ("config/x.conf", ["key = 1 # for now"]),
        ("config/x.conf", ["; for now"]),
        ("config/x.conf", ["name = don't # for now"]),
        ("packaging/x.xml", ["<!-- for now -->"]),
        ("packaging/x.plist", ["<!-- for now -->"]),
        ("docs/logo.svg", ["<!-- for now -->"]),
        ("packaging/obs/_service", ["<!-- for now -->"]),
        ("packaging/x.xml", ["<!-- Cache shape.", "for now", "-->"]),
        ("packaging/x.xml", ["<!-- For", "", "now -->"]),
        ("packaging/x.xml", ['<a b="x"/><!-- for now -->']),
        ("man/geectl.1", ['.\\" for now']),
        ("man/geectl.1", [".TH geectl 1", '.\\" for now']),
        # Extensionless shebang scripts and shell startup files.
        ("scripts/tool", ["#!/bin/sh", "# for now"]),
        ("scripts/tool", ["#!/usr/bin/env python3", "# for now"]),
        ("scripts/tool", ["#!/usr/bin/env -S python3 -u", "# for now"]),
        ("scripts/tool", ["#!/usr/bin/env FOO=bar ruby", "# for now"]),
        ("scripts/tool", ["#!/usr/bin/node", "// for now"]),
        (".bashrc", ["# for now"]),
        (".zshrc", ["# for now"]),
        # Roff section suffixes and mid-line comments.
        ("man/x.3pm", ['.\\" for now']),
        ("man/x.1p", ['.\\" for now']),
        ("man/x.10", ['.\\" for now']),
        ("man/x.man", ['.\\" for now']),
        ("man/geectl.1", [r'geectl \- foo \" for now']),
        ("man/geectl.1", [r'.B foo \" for now']),
        # A byte-order mark does not hide a comment.
        ("scripts/tool.sh", ["\ufeff# for now"]),
        ("config/x.conf", ["\ufeff# for now"]),
        ("config/x.conf", ["\ufeff; for now"]),
        ("man/geectl.1", ['\ufeff.\\" for now']),
        # XML quotes delimit inside tags and declarations only.
        ("packaging/x.xml", ["<a>don't <!-- for now --></a>"]),
        ("packaging/x.xml", ['<a>say "hi <!-- for now --></a>']),
        ("packaging/x.xml", ["<a>", "don't", "<!-- for now -->", "</a>"]),
        ("packaging/x.xml", ['<!ENTITY x "a>b"> <!-- for now -->']),
        (
            "packaging/x.xml",
            ['<!DOCTYPE a [ <!ENTITY x "a>b"> ]> <!-- for now -->'],
        ),
        ("packaging/x.xml", ["<!DOCTYPE a [", "<!-- for now -->", "]>"]),
        ("packaging/x.xml", ['<a b="x', 'y"><!-- for now --></a>']),
        # INI semicolon comments, inline and after a section.
        ("config/x.conf", ["key = 1 ; for now"]),
        ("config/x.conf", ["key = 1; for now"]),
        ("config/x.conf", ["[section] ; for now"]),
        ("config/x.conf", ['key = "a;b" ; for now']),
        ("config/x.ini", ["key = 1 ; for now"]),
        # Plural flagged shapes flag like the singular.
        ("src/lib.rs", ["// Temporary fixes for the missing leaf."]),
        ("src/lib.rs", ["// Temporary branches are kept until merged."]),
        ("src/lib.rs", ["// Workarounds for the missing leaf."]),
        ("src/lib.rs", ["// Quick fixes for the missing leaf."]),
        ("src/lib.rs", ["// Temp patches for the missing leaf."]),
        ("src/lib.rs", ["// Stopgaps for the missing leaf."]),
        ("src/lib.rs", ["// Band-aids for the missing leaf."]),
        ("src/lib.rs", ["// Temporary flags disable the check."]),
    ]
    flagged_diffs = [
        # An added line that looks like a file header is content.
        "diff --git a/src/x.c b/src/x.c\n--- a/src/x.c\n+++ b/src/x.c\n"
        "@@ -1,0 +2 @@\n+++ interim; // for now\n",
        # A C-quoted path still names the file.
        'diff --git "a/my dir/x.rs" "b/my dir/x.rs"\n'
        '--- "a/my dir/x.rs"\n+++ "b/my dir/x.rs"\n'
        "@@ -0,0 +1 @@\n+// interim shim\n",
        # Tab and newline in a synthesized header stay one path.
        sample_diff("my\tfile.rs", ["// for now"]),
        sample_diff("my\nfile.rs", ["// for now"]),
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
        ("src/app.js", ["const example = '// for now';"]),
        ("src/app.js", [r"const example = `one \` // for now`;"]),
        ("src/app.js", [r"const s = 'it\'s // for now';"]),
        ("src/app.js", [r"const s = `a ${`// for now`} b`;"]),
        ("src/app.js", ["const s = `line", "// for now", "`;"]),
        ("src/app.js", ["const re = /'/; // The label."]),
        ("src/app.jsx", ["const el = <p>// for now</p>;"]),
        ("src/app.tsx", ["const f = <T,>(x: T) => x;"]),
        ("src/app.dart", ["var s = '// for now';"]),
        ("src/app.dart", ["var s = '''// for now''';"]),
        ("src/app.dart", ["var s = r'// for now';"]),
        ("src/app.dart", ["var s = 'a ${'// for now'} b';"]),
        ("src/app.php", ["<?php $s = '// for now';"]),
        ("src/app.php", ["<?php $s = <<<EOT", "// for now", "EOT;"]),
        ("src/app.php", [r"<?php $s = `echo // for now`;"]),
        ("src/app.php", ["<p>// for now</p>"]),
        ("src/app.php", ["<?php $x = 1; ?>", "<p># for now</p>"]),
        ("src/app.php", ["<?php // note ?> <p>// for now</p>"]),
        ("src/style.css", ["a { content: '// for now'; }"]),
        ("src/style.css", ["a { background: url(//cdn.example.invalid/for-now); }"]),
        ("src/style.scss", ["a { content: '// for now'; }"]),
        ("src/app.proto", ["option x = '// for now';"]),
        ("src/app.groovy", ["def s = '// for now'"]),
        ("src/app.groovy", ["def s = '''// for now'''"]),
        ("src/app.groovy", [r"def s = /\/\/ for now/"]),
        ("build.gradle", ["def s = '// for now'"]),
        ("src/Main.java", ['String s = """say " // for now""";']),
        ("src/app.kt", ['val s = """say " // for now"""']),
        ("src/app.kt", ['val s = "a ${"// for now"} b"']),
        ("src/app.scala", ['val s = """say " // for now"""']),
        ("src/app.cs", ['string s = """say " // for now""";']),
        ("src/app.cs", ['string s = @"say "" // for now";']),
        ("src/app.cs", ['string s = $"a {"// for now"} b";']),
        ("src/app.swift", ['let s = #"say " // for now"#']),
        ("src/app.swift", [r'let s = "a \("// for now") b"']),
        ("src/app.tf", ["x = <<-EOT", "// for now", "EOT"]),
        ("src/app.tf", ['x = "${format("// for now")}"']),
        ("src/app.zig", [r"const s = \\ // for now"]),
        ("src/app.cpp", [r'auto s = R"tag(say " // for now)tag";']),
        ("config.yml", ["key: 'it''s # for now'"]),
        ("config.yml", ["key: |", "  # for now", "next: 1"]),
        ("config.yml", ['key: say "hi" # The label.']),
        ("src/tool.py", ['x = f\'{"# for now"}\'']),
        ("scripts/tool.sh", [r"x=$'it\'s # for now'"]),
        ("scripts/tool.sh", ["cat <<EOF", "# for now", "EOF"]),
        ("scripts/tool.sh", ["echo a' # for now 'b"]),
        ("scripts/tool.sh", ['cat <<<"for now"']),
        ("scripts/tool.sh", ["cat <<<'for now'"]),
        ("scripts/tool.fish", [r"echo 'it\'s # for now'"]),
        ("src/app.rb", ["x = %q{# for now}"]),
        ("src/app.rb", ["x = <<~EOS", "# for now", "EOS"]),
        ("src/app.pl", ["my $x = q{# for now};"]),
        ("src/app.pl", ["$x =~ s/# for now/clean/;"]),
        ("justfile", ["x := `echo # for now`"]),
        ("config.toml", [r'x = """say \"\"\" # for now"""']),
        ("CMakeLists.txt", ["set(x [[# for now]])"]),
        ("src/tool.awk", ["/[# for now]/ { print }"]),
        (".gitignore", ["foo # for now"]),
        ("units/app.service", ["ExecStart=/bin/echo # for now"]),
        (".github/workflows/x.yml", ["steps:", "  - run: |", "    echo '# for now'"]),
        ("Dockerfile", ["COPY <<EOF /app/x", "# for now", "EOF"]),
        ("src/style.css", ["a { background: url(data:image/svg+xml,/*for-now*/); }"]),
        ("src/style.scss", ["a { background: url(//cdn.example.invalid/for-now); }"]),
        ("config.yml", ["key: |2-", "  # for now"]),
        ("config.yml", ["key: >2+", "  # for now"]),
        (".gitignore", [" # for now"]),
        (".gitattributes", [" # for now"]),
        (".dockerignore", [" # for now"]),
        ("src/lib.rs", ["// A key used to sign tokens is loaded here."]),
        ("src/lib.rs", ["// Tools used to build the package are listed."]),
        ("src/lib.rs", ["// The interim response is skipped."]),
        ("Makefile", ["define FOO", "# for now", "endef"]),
        ("Makefile", ["\techo 'a # for now'"]),
        # Runtime records at a state change stay clean.
        ("src/lib.rs", ["// Delete this cache entry when it expires."]),
        ("src/lib.rs", ["// Delete this entry when it expires."]),
        ("src/lib.rs", ["// Delete it when it expires."]),
        ("src/lib.rs", ["// Remove this entry once it is merged."]),
        ("src/lib.rs", ["// Keep the lock until the write is released."]),
        ("src/lib.rs", ["// Keep the entry until it is merged into the index."]),
        ("src/lib.rs", ["// Keep it until it is merged into the index."]),
        ("src/lib.rs", ["// Once it is merged into the index, remove it."]),
        ("src/lib.rs", ["// Remove the file once it is published to the repo."]),
        # Naming and protocol uses stay clean.
        ("src/lib.rs", ["// See https://example.invalid/docs/for-now for the format."]),
        ("src/lib.rs", ["// A workaround-free path."]),
        ("src/lib.rs", ["// The interim-dir is cleaned on drop."]),
        ("src/lib.rs", ["// Interim certificates are validated."]),
        ("src/lib.rs", ["// The workaround flag disables the check."]),
        ("src/lib.rs", ["// A temporary branch name is generated."]),
        ("src/lib.rs", ["// The interim-cache is cleaned on drop."]),
        ("src/lib.rs", ["// The interim-state is cleaned on drop."]),
        ("src/lib.rs", ["// The workaround-mode is cleaned on drop."]),
        ("src/lib.rs", ["// The stopgap-mode is cleaned on drop."]),
        ("src/lib.rs", ["// A temporary branch is created for the build."]),
        ("src/lib.rs", ["// The temporary check file is removed on drop."]),
        ("src/lib.rs", ["// The temporary file is removed on drop."]),
        ("src/lib.rs", ["// Historically significant dates parse as-is."]),
        ("src/lib.rs", ["// The formerly-known-as field is preserved."]),
        ("src/lib.rs", ["// We found the entry and return it."]),
        ("src/lib.rs", ["// We saw the error and retry."]),
        ("src/lib.rs", ["// The state changed to ready."]),
        ("Dockerfile", ['RUN ["echo", "# for now"]']),
        ("Dockerfile", ['RUN --mount=type=cache ["echo", "# for now"]']),
        ("Dockerfile", ["RUN [ -f x ] # Print the label."]),
        ("src/lib.rs", ["// A temporary path containing a literal."]),
        ("src/lib.rs", ["// A rename lists both paths: the old path deleted."]),
        ("src/lib.rs", ["// The next build keeps the old behaviour."]),
        ("src/lib.rs", ["// This passes on the old code too."]),
        ("config/x.conf", ['key = "# for now"']),
        ("config/x.conf", ["key = '# for now'"]),
        ("config/x.conf", ["color = #fff"]),
        ("packaging/x.xml", ['<a b="<!-- for now -->"/>']),
        ("packaging/x.xml", ["<a><![CDATA[<!-- for now -->]]></a>"]),
        ("packaging/x.xml", ['<?xml version="1.0"?><!-- Cache shape. -->']),
        ("packaging/x.xml", ['<!DOCTYPE plist PUBLIC "-//Apple//DTD" "x.dtd">']),
        ("packaging/x.xml", ["<a>for now</a>"]),
        ("man/geectl.1", [".SH NAME", "geectl \\- for now"]),
        ("tests/local_build_e2e/tumbleweed.conf", ["# for now"]),
        # No shebang, no known syntax: prose stays unscanned, and a
        # compressed man page is binary.
        ("LICENSE", ["# for now"]),
        ("scripts/tool", ["# for now"]),
        ("man/geectl.1.gz", ['.\\" for now']),
        ("scripts/tool", ["#!/bin/sh", "# Print the label."]),
        ("scripts/tool.sh", ["\ufeff#!/bin/sh", "# Print the label."]),
        # Plural domain shapes stay clean like the singular.
        ("src/lib.rs", ["// The workaround flags disable the check."]),
        ("src/lib.rs", ["// Temporary branch names are generated."]),
        ("src/lib.rs", ["// The interim-dirs are cleaned on drop."]),
        ("src/lib.rs", ["// The interim-files are cleaned on drop."]),
        ("src/lib.rs", ["// The interim-directories are cleaned on drop."]),
        ("src/lib.rs", ["/// Program Temporary Fixes operations."]),
        ("src/lib.rs", ["// The temporary directories are removed on drop."]),
        ("src/lib.rs", ["// The temporary files are removed on drop."]),
        # XML text quotes and declaration values are literal text.
        ("packaging/x.xml", ["<a>don't</a>"]),
        ("packaging/x.xml", ['<a>say "hi" for now</a>']),
        ("packaging/x.xml", ['<!ENTITY x "a>b">']),
        ("packaging/x.xml", ['<!DOCTYPE a [ <!ENTITY x "a>b"> ]>']),
        ("packaging/x.xml", ["<a b='x>y'>for now</a>"]),
        # A semicolon glued into a conf value is value text, and a
        # quoted semicolon is string content. Systemd takes a
        # semicolon comment at the line start only.
        ("config/x.conf", ["key = a;b"]),
        ("config/x.conf", ['key = "a ; for now"']),
        ("config/x.conf", ["key = 'a ; for now'"]),
        ("units/x.service", ["ExecStart=/bin/echo ; for now"]),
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
        # An existing line below completes a wrapped phrase.
        (
            "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n"
            "+++ b/src/lib.rs\n@@ -1,0 +2 @@\n+// For\n",
            {"src/lib.rs": ["// Cache shape.", "// For", "// now, keep both."]},
        ),
        (
            "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n"
            "+++ b/src/lib.rs\n@@ -1,0 +2 @@\n+// For\n",
            {"src/lib.rs": ["// Cache shape.", "// For", "//", "// now, keep both."]},
        ),
        # An edit inside an existing block comment is a comment.
        (
            "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n"
            "+++ b/src/lib.rs\n@@ -2 +2 @@\n-  old\n+  interim shim\n",
            {"src/lib.rs": ["/* Cache shape.", "  interim shim", "*/"]},
        ),
    ]
    # Exact finding lines: a here-string word is not a heredoc
    # marker, and a heredoc body is literal until its terminator.
    exact = [
        (
            "scripts/tool.sh",
            [
                'read -r value <<< "hello"',
                "# for now",
                'echo "$value"',
                "# temporary fix",
            ],
            [2, 4],
        ),
        ("scripts/tool.sh", ["cat <<<EOF", "# for now", "# temporary fix"], [2, 3]),
        ("scripts/tool.sh", ["cat <<< EOF", "# for now", "# temporary fix"], [2, 3]),
        (
            "scripts/tool.sh",
            ["cat <<<'hello'", "# for now", "# temporary fix"],
            [2, 3],
        ),
        (
            "scripts/tool.sh",
            ['cat <<<"hello" # temporary fix', "# for now"],
            [1, 2],
        ),
        (
            "scripts/tool.sh",
            ["cat <<< 'a # for now' # temporary fix", "# for now"],
            [1, 2],
        ),
        (
            "scripts/tool.sh",
            ["read -r value 0<<<hello", "# for now", "# temporary fix"],
            [2, 3],
        ),
        (
            "scripts/tool.sh",
            ["cat <<<$hello", "# for now", "# temporary fix"],
            [2, 3],
        ),
        (
            "scripts/tool.sh",
            ["cat <<<$'hello'", "# for now", "# temporary fix"],
            [2, 3],
        ),
        (
            "scripts/tool.sh",
            ["cat <<<$(echo hello)", "# for now", "# temporary fix"],
            [2, 3],
        ),
        (
            "scripts/tool.zsh",
            ['cat <<<"hello"', "# for now", "# temporary fix"],
            [2, 3],
        ),
        (
            "scripts/tool.ksh",
            ['cat <<<"hello"', "# for now", "# temporary fix"],
            [2, 3],
        ),
        (
            "scripts/tool.fish",
            ["echo <<< hello", "# for now", "# temporary fix"],
            [2, 3],
        ),
        (
            "scripts/tool.fish",
            ["cat <<EOF", "# for now", "# temporary fix"],
            [2, 3],
        ),
        (
            "Makefile",
            ["x:", '\tcat <<<"hello"', "# for now", "# temporary fix"],
            [3, 4],
        ),
        (
            "justfile",
            ["x:", '    cat <<<"hello"', "    # for now", "# temporary fix"],
            [3, 4],
        ),
        (
            "packaging/tool.spec",
            ['cat <<<"hello"', "# for now", "# temporary fix"],
            [2, 3],
        ),
        ("Dockerfile", ['RUN cat <<<"hello"', "# for now"], [2]),
        (
            ".github/workflows/x.yml",
            [
                "steps:",
                "  - run: |",
                '    cat <<<"hello"',
                "    # for now",
                "    # temporary fix",
            ],
            [4, 5],
        ),
        (
            "Dockerfile",
            [
                "RUN <<EOF",
                'cat <<<"hello"',
                "# for now",
                "EOF",
                "# temporary fix",
            ],
            [3, 5],
        ),
        (
            "scripts/tool.sh",
            ["cat <<EOF", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["cat <<-EOF", "\t# for now", "\tEOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["cat <<'EOF'", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ['cat <<"EOF"', "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            [r"cat <<\EOF", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            [r"cat <<E\OF", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["cat <<'E'OF", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ['cat <<E"O"F', "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["cat <<$EOF", "# for now", "$EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["cat <<EOF#x", "# for now", "EOF#x", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["cat <<'E OF'", "# for now", "E OF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["cat <<$'EOF'", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["cat << EOF", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["cat <<- EOF", "\t# for now", "\tEOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["cat <<EOF>/dev/null", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            [
                "cat <<EOF <<EOF2",
                "# for now",
                "EOF",
                "# temporary fix",
                "EOF2",
                "# for now",
            ],
            [6],
        ),
        (
            "scripts/tool.sh",
            ["cat <<EOF <<<word", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["cat <<<word <<EOF", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["cat <<EOF # for now", "body", "EOF", "# temporary fix"],
            [1, 4],
        ),
        ("scripts/tool.sh", ["echo ${a[i<<j]}", "# for now"], [2]),
        ("scripts/tool.sh", ["a[i<<j]=x", "# for now"], [2]),
        ("scripts/tool.sh", ["echo $[i<<j]", "# for now"], [2]),
        ("scripts/tool.sh", ["x=$((i<<j))", "# for now"], [2]),
        ("scripts/tool.sh", ["((i<<j))", "# for now"], [2]),
        (
            "Makefile",
            ["x:", "\tcat <<EOF", "\t# for now", "\tEOF", "# temporary fix"],
            [5],
        ),
        (
            "justfile",
            [
                "x:",
                "    cat <<EOF",
                "    # for now",
                "    EOF",
                "# temporary fix",
            ],
            [5],
        ),
        (
            "src/app.rb",
            ["x = <<~EOS", "# for now", "EOS", "# temporary fix"],
            [4],
        ),
        (
            "src/app.rb",
            ["x = <<-EOS", "# for now", "  EOS", "# temporary fix"],
            [4],
        ),
        (
            "src/app.rb",
            ["x = <<'EOS'", "# for now", "EOS", "# temporary fix"],
            [4],
        ),
        (
            "src/app.rb",
            ['x = <<"EOS"', "# for now", "EOS", "# temporary fix"],
            [4],
        ),
        (
            "src/app.rb",
            ["x = <<`EOS`", "# for now", "EOS", "# temporary fix"],
            [4],
        ),
        (
            "src/app.rb",
            ["arr <<<<~EOS", "# for now", "EOS", "# temporary fix"],
            [4],
        ),
        (
            "src/app.rb",
            ["arr << <<~EOS", "# for now", "EOS", "# temporary fix"],
            [4],
        ),
        (
            "src/app.rb",
            ["arr <<<<'EOS'", "# for now", "EOS", "# temporary fix"],
            [4],
        ),
        (
            "src/app.rb",
            ["x = <<<EOS", "# for now", "EOS", "# temporary fix"],
            [2, 4],
        ),
        ("src/app.rb", ["arr << ITEM", "# for now"], [2]),
        (
            "src/app.pl",
            ["print <<EOF;", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "src/app.pl",
            ["print <<~EOF;", "  # for now", "  EOF", "# temporary fix"],
            [4],
        ),
        (
            "src/app.pl",
            ["print <<'EOF';", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "src/app.pl",
            ['print <<"EOF";', "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "src/app.pl",
            [r"print <<\EOF;", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "src/app.pl",
            ["print <<`EOF`;", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "src/app.pl",
            ["my $x = <<<EOF;", "# for now", "EOF", "# temporary fix"],
            [2, 4],
        ),
        ("src/app.pl", ["my $x = $a << 2;", "# for now"], [2]),
        (
            "src/app.php",
            ["<?php $s = <<<EOT;", "// for now", "EOT;", "// temporary fix"],
            [4],
        ),
        (
            "src/app.php",
            ["<?php $s = <<<'EOT';", "// for now", "EOT;", "// temporary fix"],
            [4],
        ),
        (
            "src/app.php",
            ['<?php $s = <<<"EOT";', "// for now", "EOT;", "// temporary fix"],
            [4],
        ),
        (
            "src/app.php",
            ["<?php $x = $a << <<<EOT;", "// for now", "EOT;", "// temporary fix"],
            [4],
        ),
        (
            "src/app.php",
            ["<?php $x = $a <<<<<EOT;", "// for now", "EOT;", "// temporary fix"],
            [4],
        ),
        (
            "src/app.php",
            ["<?php $x = $a <<<<EOT;", "// for now", "EOT;", "// temporary fix"],
            [2, 4],
        ),
        (
            "src/app.tf",
            ["x = <<EOT", "# for now", "EOT", "# temporary fix"],
            [4],
        ),
        (
            "src/app.tf",
            ["x = <<-EOT", "# for now", "EOT", "# temporary fix"],
            [4],
        ),
        (
            "src/app.tf",
            ["x = <<<EOT", "# for now", "EOT", "# temporary fix"],
            [2, 4],
        ),
        (
            "scripts/tool.sh",
            ["diff <(cat <<<a) <(cat <<<b) # for now", "# temporary fix"],
            [1, 2],
        ),
        (
            "scripts/tool.sh",
            ["cat <file # for now", "# temporary fix"],
            [1, 2],
        ),
        (
            "scripts/tool.sh",
            ["cat <<''", "# for now", "", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["declare -A a; a[i<<j]=x # for now", "# temporary fix"],
            [1, 2],
        ),
        (
            "scripts/tool.sh",
            ["for i in x; do a[i<<j]=x; done # for now", "# temporary fix"],
            [1, 2],
        ),
        # A subscript assignment statement declines the shift;
        # the same text after a builtin is a heredoc redirection,
        # and a compound assignment subscript is literal either way.
        ("scripts/tool.sh", ["if a[i<<j]=x; then echo; fi", "# for now"], [2]),
        ("scripts/tool.sh", ["while a[i<<j]=x; do echo; done", "# for now"], [2]),
        ("scripts/tool.sh", ["until a[i<<j]=x; do echo; done", "# for now"], [2]),
        (
            "scripts/tool.sh",
            ["if true; then echo; elif a[i<<j]=x; then echo; fi", "# for now"],
            [2],
        ),
        ("scripts/tool.sh", ["! a[i<<j]=x", "# for now"], [2]),
        ("scripts/tool.sh", ["FOO=bar a[i<<j]=x", "# for now"], [2]),
        ("scripts/tool.sh", ["a=([i<<j]=x)", "# for now"], [2]),
        ("scripts/tool.sh", ["a+=([i<<j]=x)", "# for now"], [2]),
        ("scripts/tool.sh", ["declare -A a=([i<<j]=x)", "# for now"], [2]),
        ("scripts/tool.sh", ["export a=([i<<j]=x)", "# for now"], [2]),
        ("scripts/tool.sh", ["local a=([i<<j]=x)", "# for now"], [2]),
        (
            "scripts/tool.sh",
            ["declare a[i<<j]=x", "# for now", "j]=x", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["typeset a[i<<j]=x", "# for now", "j]=x", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["local a[i<<j]=x", "# for now", "j]=x", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["export a[i<<j]=x", "# for now", "j]=x", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["readonly a[i<<j]=x", "# for now", "j]=x", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["command a[i<<j]=x", "# for now", "j]=x", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["builtin a[i<<j]=x", "# for now", "j]=x", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["let a[i<<j]=x", "# for now", "j]=x", "# temporary fix"],
            [4],
        ),
        # Quoted arithmetic, test, and expansion openers open
        # nothing; a heredoc in a substitution nested inside
        # those contexts is a heredoc with a literal body.
        (
            "scripts/tool.sh",
            ['echo "((" ; cat <<EOF', "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ['echo "[[" ; cat <<EOF', "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ['echo "${" ; cat <<EOF', "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ['echo "$[" ; cat <<EOF', "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ['[[ $x == "[[" ]] && cat <<EOF', "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ['echo "$((1)) ((" ; cat <<EOF', "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["echo ${x:-$(cat <<EOF", "# for now", "EOF", ")}", "# temporary fix"],
            [5],
        ),
        (
            "scripts/tool.sh",
            ["[[ $(cat <<EOF", "# for now", "EOF", ") == x ]]", "# temporary fix"],
            [5],
        ),
        (
            "scripts/tool.sh",
            ['echo "$(cat <<EOF)"', "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ['echo "${x:-$(cat <<EOF)}"', "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["((cat <<EOF); echo after)", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["echo [[ <<EOF", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        # A shift by a heredoc: Perl four characters, PHP five
        # and seven.
        (
            "src/app.pl",
            ["my $x = 1 <<<<EOF;", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "src/app.pl",
            ["my $x = 1 <<<<~EOF;", "  # for now", "  EOF", "# temporary fix"],
            [4],
        ),
        (
            "src/app.pl",
            ["my $x = 1 <<<<'EOF';", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
        (
            "src/app.php",
            ["<?php $x = $a <<<<<<<EOT;", "// for now", "EOT;", "// temporary fix"],
            [4],
        ),
        # Marker whitespace is significant, and a substitution
        # close after the marker ends the heredoc as code.
        (
            "scripts/tool.sh",
            ["cat <<'EOF '", "# for now", "EOF ", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            [r"cat <<EOF\ ", "# for now", "EOF ", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["cat <<'EOF\t'", "# for now", "EOF\t", "# temporary fix"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["x=$(cat <<EOF", "body", "EOF)", "# for now"],
            [4],
        ),
        (
            "scripts/tool.sh",
            ["x=`cat <<EOF`", "# for now", "EOF", "# temporary fix"],
            [4],
        ),
    ]
    failures = []
    # Separated comment hunks: the seed and completion walks are
    # bounded to the joined-phrase window, so a thousand hunks
    # over a long comment run scan in well under the bound.
    import time

    timing_lines = []
    timing_diff = [
        "diff --git a/src/lib.rs b/src/lib.rs",
        "--- a/src/lib.rs",
        "+++ b/src/lib.rs",
    ]
    for index in range(1000):
        timing_lines.append(f"// existing comment line {index} with words")
        timing_lines.append(f"// added comment line {index} with words")
        timing_diff.append(f"@@ -{2 * index + 1},1 +{2 * index + 1},2 @@")
        timing_diff.append(f"+{timing_lines[-1]}")
    started = time.monotonic()
    scan_diff(
        "\n".join(timing_diff) + "\n", {"src/lib.rs": timing_lines}
    )
    if time.monotonic() - started > 10:
        failures.append("separated comment hunks scan too slowly")
    # Invalid UTF-8 scans with replacement, never skipped.
    import tempfile

    with tempfile.NamedTemporaryFile(
        "wb", suffix=".rs", delete=False
    ) as handle:
        handle.write(b"// cafe\xe9 for now\n")
        probe_path = handle.name
    try:
        probe_lines = _read_lines(probe_path)
        if not probe_lines or not scan_diff(
            sample_diff("probe.rs", probe_lines), {"probe.rs": probe_lines}
        ):
            failures.append("invalid UTF-8 file not flagged")
    finally:
        os.unlink(probe_path)
    # A committed diff takes lexical state from HEAD: a dirty
    # worktree neither invents nor hides committed narration.
    # The whole-tree scan covers extensionless shebang scripts
    # and shell startup files.
    import shutil

    def scan_scans(scans):
        found = []
        for diff, contents in scans:
            found.extend(scan_diff(diff, contents))
        return found

    repo = tempfile.mkdtemp()
    cwd = os.getcwd()
    saved_env = {key: os.environ.get(key) for key in ("HOME", "GIT_CONFIG_NOSYSTEM")}
    try:
        os.environ["HOME"] = repo
        os.environ["GIT_CONFIG_NOSYSTEM"] = "1"

        def git(*args):
            subprocess.run(
                ["git", *args], cwd=repo, check=True, capture_output=True
            )

        def write(path, text):
            full = os.path.join(repo, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as handle:
                handle.write(text)

        git("init", "-q")
        git("config", "user.name", "Self Test")
        git("config", "user.email", "self-test@example.invalid")
        write("README", "base\n")
        git("add", ".")
        git("commit", "-q", "-m", "base")
        write("c.rs", 'let s = r#"line\n// for now\n"#;\n')
        git("add", ".")
        git("commit", "-q", "-m", "raw string")
        os.chdir(repo)
        if scan_scans(collect_diff("HEAD^")):
            failures.append("committed raw string flagged")
        write("c.rs", "// for now\n")
        if scan_scans(collect_diff("HEAD^")):
            failures.append("dirty worktree invented committed narration")
        git("checkout", "-q", "--", "c.rs")
        write("c.rs", "// temporary fix\n")
        git("add", ".")
        git("commit", "-q", "-m", "narration")
        if not scan_scans(collect_diff("HEAD^")):
            failures.append("committed narration not flagged")
        write("c.rs", 'let s = r#"line\n// temporary fix\n"#;\n')
        if not scan_scans(collect_diff("HEAD^")):
            failures.append("dirty worktree hid committed narration")
        git("checkout", "-q", "--", "c.rs")
        write("scripts/tool", "#!/bin/sh\n# for now\n")
        write(".bashrc", "# for now\n")
        git("add", ".")
        found_paths = {finding[0] for finding in scan_scans(collect_all())}
        if not {"scripts/tool", ".bashrc"} <= found_paths:
            failures.append(f"whole-tree scan missed shebang files: {found_paths}")
    finally:
        os.chdir(cwd)
        for key, value in saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        shutil.rmtree(repo, ignore_errors=True)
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
    for path, lines, expected in exact:
        found = [
            line_no
            for _, line_no, _, _ in scan_diff(
                sample_diff(path, lines), {path: lines}
            )
        ]
        if found != expected:
            failures.append(
                f"exact lines: {path}: {lines[0]} -> {found}, want {expected}"
            )
    if failures:
        for failure in failures:
            print(f"self-test: {failure}", file=sys.stderr)
        return 1
    flagged_count = (
        len(flagged)
        + len(flagged_diffs)
        + len(flagged_diffs_with_contents)
        + len(exact)
    )
    clean_count = len(clean) + len(clean_diffs)
    print(f"self-test: {flagged_count} flagged, {clean_count} clean, all as expected")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", help="diff base ref; scans BASE...HEAD")
    parser.add_argument(
        "--all",
        action="store_true",
        help="scan every tracked file with a known comment syntax",
    )
    parser.add_argument("--self-test", action="store_true", help="run sample checks")
    args = parser.parse_args(argv)
    if args.all and args.base:
        parser.error("--all and --base are mutually exclusive")
    if args.self_test and (args.all or args.base):
        parser.error("--self-test scans nothing; combine it with no scan mode")
    if args.self_test:
        return self_test()
    scans = collect_all() if args.all else collect_diff(args.base)
    findings = []
    for diff, contents in scans:
        findings.extend(scan_diff(diff, contents))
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
